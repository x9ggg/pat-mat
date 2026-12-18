//! End-to-end Rust daemon, CLI, and MCP integration tests for Phase 3 Issue #42
//! (`[39] 持久队列恢复与未知投递核对`; ADR 0004, ADR 0005, ADR 0008; Q14, Q15, Q19, Q20, Q27).
//!
//! Covers all 4 acceptance criteria against the compiled `patmat-rs` daemon, SQLite v5 store,
//! isolated mock `herdr`/`hc` hosts, Codex rollout JSONL fixtures, explicit management CLI
//! (`patmat manage resolve-delivery` / `resolve`), and desktop MCP (`patmat-manage`), recording
//! exact host receive counts, before/after IDs, and exact queue delivery order:
//!
//! - AC1: Restart recovers ONLY definitely-unsent `queued` items; never resurrects failed-admission,
//!   replaced, cancelled, or revoked items; merged batches (both delivered and crashed-after-claim)
//!   remain traceable item-by-item; transient unreachable across restart never marks exited and
//!   delivers upon recovery; confirmed exit across restart terminates queued items
//!   (`ended_target_gone`) and NEVER re-dispatches to a same-name reopened instance.
//! - AC2: Lost ack / `delivery_unknown` pauses ONLY that target (`herdr` & `hc`); automatic
//!   verification runs FIRST by `(original_instance, submitted input_marker, turn/seq advance)` or
//!   verified Codex rollout JSONL match; marker-only-in-draft stays inconclusive & paused; other
//!   targets continue normally; `--wait` timeout NEVER unpauses the target; zero screen text ever
//!   persists into SQLite/WAL/logs.
//! - AC3: Ordinary agents can only query/report (cannot resolve/unpause); `legacy_basic` pairings
//!   and private file-relay / loopback HTTP cannot resolve/unpause; ambiguous-origin `Full` desktop
//!   requires local user confirmation; explicit management CLI and Full MCP support all 3 branches
//!   (`confirm_received`, `abandon`, and confirmed `redispatch` with linked NEW ID preserving the
//!   original unknown record AND delivering strictly BEFORE dependent subsequent queued items);
//!   original delivery evidence, human decision, linked new ID, and actual outcome are persisted
//!   separately (human choice is NEVER recorded as a host receipt).
//! - AC4: Concurrent dual-management decisions (`Barrier`), decision racing with late evidence
//!   (both orderings: late reply before commit AND late reply after redispatch while retry is
//!   queued), and daemon `SIGKILL` restart after every decision produce ZERO duplicate host
//!   deliveries; post-recovery still enforces incarnation identity, sub-agent single open turn
//!   occupancy, and host input protection; human confirmation != execution or acceptance.

#![cfg(feature = "test-support")]

#[path = "common/desktop.rs"]
mod desktop_common;
#[path = "common/relay_http.rs"]
mod relay_http;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use patmat::desktop::{SigningPolicy, VerifiedChain};
use patmat_core::queue::{ResolutionSource, ResolutionState};
use patmat_core::{DeliveryDeferReason, QueueItemState};
use patmat_proto::{
    ClientKind, HelloParams, PROTO_VERSION, RpcRequest, RpcResponse, read_frame, write_frame,
};
use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

const CODEX_TARGET_SID: &str = "42424242-1111-2222-3333-444444444444";
const SECRET_SCREEN_MARKER: &str = "SECRET_SCREEN_TEXT_ISSUE42_NEVER_PERSIST";

struct RecoverySandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    codex_home: PathBuf,
    config_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
    apps_dir: PathBuf,
    herdr_sock: String,
    project_dir: PathBuf,
}

impl RecoverySandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm42-")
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
        let codex_home = root.path().join("codex-home");
        let config_dir = root.path().join("config");
        let mock_state = root.path().join("mock-state");
        let state_dir = root.path().join("daemon-state");
        let apps_dir = root.path().join("Applications");
        let project_dir = root.path().join("proj-42");
        for d in [
            &bin_dir,
            &home_dir,
            &codex_home.join("sessions/2026/12/18"),
            &config_dir,
            &mock_state,
            &state_dir,
            &apps_dir,
            &project_dir,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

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

        let socket_path = sock_dir.path().join("d.sock");
        let sb = RecoverySandbox {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            codex_home,
            config_dir,
            mock_state,
            state_dir,
            socket_path,
            apps_dir,
            herdr_sock,
            project_dir,
        };
        sb.install_mock_herdr();
        sb.install_mock_hc();
        sb
    }

    fn patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    fn path_env(&self) -> String {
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

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(self.patmat_bin());
        c.args(args);
        c.env_clear();
        c.env("PATH", self.path_env());
        c.env("HOME", &self.home_dir);
        c.env("CODEX_HOME", &self.codex_home);
        c.env("MOCK_STATE", &self.mock_state);
        c.env("PATMAT_TEST_MODE", "1");
        c.env("PATMAT_STATE_DIR", &self.state_dir);
        c.env("PATMAT_CONFIG_DIR", &self.config_dir);
        c.env("PATMAT_SOCKET", &self.socket_path);
        c.env("PATMAT_TEST_QUEUE_POLL_MS", "35");
        c.env("PATMAT_TEST_AUTO_RESULT_POLL_MS", "50");
        c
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

    fn run_hc(&self, term_id: &str, args: &[&str], stdin_body: Option<&str>) -> Output {
        let mut c = self.cmd(args);
        c.env("HC_TERMINAL_ID", term_id);
        c.env("HC_SCOPE", "hc-ws1");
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

    fn run_manage(&self, args: &[&str], stdin_body: Option<&str>) -> Output {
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

    fn install_mock_herdr(&self) {
        let script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
printf '%s\n' "$*" >>"$state/herdr.log"
while [ $# -gt 0 ]; do
  case "$1" in
    --socket) shift 2 ;;
    *) break ;;
  esac
done
case "${{1:-}}" in
  --version)
    printf 'herdr 0.2.0\n'
    ;;
  session)
    if [ "${{2:-}}" = "list" ]; then
      if [ -f "$state/session_list_fail" ]; then
        printf '{{"error":{{"code":"host_unavailable","message":"session list offline"}}}}\n' >&2
        exit 1
      fi
      cat "$state/sessions.json"
    fi
    ;;
  tab)
    sub=${{2:-}}; shift 2
    case "$sub" in
      create)
        seq=$(cat "$state/spawn_seq" 2>/dev/null || echo 10)
        seq=$((seq + 1))
        echo "$seq" >"$state/spawn_seq"
        pane="w1:p${{seq}}"
        printf '{{"result":{{"tab":{{"tab_id":"tab-%s"}},"root_pane":{{"pane_id":"%s"}}}}}}\n' "$seq" "$pane"
        ;;
    esac
    ;;
  pane)
    sub=${{2:-}}; shift 2
    case "$sub" in
      get)
        pane=$1
        printf '{{"result":{{"pane":{{"pane_id":"%s","workspace_id":"ws1"}}}}}}\n' "$pane"
        ;;
      report-metadata)
        pane=$1; shift
        tmp=$(mktemp)
        cp "$state/agents.json" "$tmp"
        while [ $# -gt 0 ]; do
          case "$1" in
            --token)
              kv=$2; k=${{kv%%=*}}; v=${{kv#*=}}
              jq --arg p "$pane" --arg k "$k" --arg v "$v" '.result.agents |= map(if .pane_id == $p then .tokens[$k] = $v else . end)' "$tmp" >"$tmp.2"
              mv "$tmp.2" "$tmp"
              shift 2 ;;
            --clear-token)
              k=$2
              jq --arg p "$pane" --arg k "$k" '.result.agents |= map(if .pane_id == $p then del(.tokens[$k]) else . end)' "$tmp" >"$tmp.2"
              mv "$tmp.2" "$tmp"
              shift 2 ;;
            --source | --ttl-ms) shift 2 ;;
            *) shift ;;
          esac
        done
        mv "$tmp" "$state/agents.json"
        printf '{{"result":{{"ok":true}}}}\n'
        ;;
      close)
        pane=$1
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(select(.pane_id != $p))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{{"result":{{"ok":true}}}}\n'
        ;;
    esac
    ;;
  agent)
    sub=${{2:-}}; shift 2
    case "$sub" in
      list)
        if [ -f "$state/get_fail_all" ]; then
          printf '{{"error":{{"code":"host_unavailable","message":"transient herdr socket error"}}}}\n' >&2
          exit 1
        fi
        cat "$state/agents.json"
        ;;
      get)
        target=$1
        if [ -f "$state/get_fail_${{target}}" ] || [ -f "$state/get_fail_all" ]; then
          printf '{{"error":{{"code":"host_unavailable","message":"transient herdr socket error"}}}}\n' >&2
          exit 1
        fi
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {{result:{{agent:.}}}}' "$state/agents.json")
        if [ -z "$out" ]; then
          printf '{{"error":{{"code":"not_found","message":"no agent %s"}}}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      read)
        target=$1
        printf '%s\n' "$target" >>"$state/herdr_read.log"
        if [ -f "$state/read_fail_${{target}}" ]; then
          printf '{{"error":{{"code":"read_failed","message":"screen read failed"}}}}\n' >&2
          exit 1
        fi
        if [ -f "$state/screen_${{target}}" ]; then
          cat "$state/screen_${{target}}"
        elif [ -f "$state/screen" ]; then
          cat "$state/screen"
        else
          printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
        fi
        ;;
      send-keys)
        printf '%s\n' "$*" >>"$state/send_keys.log"
        printf '{{"result":{{"ok":true}}}}\n'
        ;;
      start)
        name=$1; kind="claude"; pane="w1:p11"; shift
        while [ $# -gt 0 ]; do
          case "$1" in
            --kind) kind=$2; shift 2 ;;
            --pane) pane=$2; shift 2 ;;
            --) shift; break ;;
            *) shift ;;
          esac
        done
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$name" --arg k "$kind" \
          '.result.agents += [{{"pane_id":$p,"name":$n,"agent":$k,"agent_status":"idle","cwd":"/tmp","tab_id":"tab-sub","terminal_id":("term-" + $p),"state_change_seq":1,"agent_session":{{"agent":$k,"source":("herdr:" + $k),"kind":"id","value":("sess-" + $p)}},"tokens":{{"name":$n}}}}]' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{{"result":{{"ok":true}}}}\n'
        ;;
      prompt)
        target=$1 text=$2
        mode="ok"
        if [ -f "$state/prompt_mode_${{target}}" ]; then
          mode=$(cat "$state/prompt_mode_${{target}}")
        elif [ -f "$state/prompt_mode" ]; then
          mode=$(cat "$state/prompt_mode")
        fi
        if [ "$mode" != blocked ] && [ "$mode" != rejected ]; then
          jq -cn --arg p "$target" --arg t "$text" '{{pane:$p, text:$t}}' >>"$state/herdr_deliveries"
        fi
        case "$mode" in
          ok)
            tmp=$(mktemp)
            jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
            printf '{{"result":{{"ok":true,"agent_status":"working"}}}}\n'
            ;;
          stalled_advance)
            tmp=$(mktemp)
            jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
            printf '{{"error":{{"code":"agent_prompt_stalled","message":"stalled"}}}}\n' >&2
            exit 1
            ;;
          stalled_advance_submitted)
            first_line=$(printf '%s\n' "$text" | head -n 1)
            printf '{secret}\n%s\n\n\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n' "$first_line" >"$state/screen_${{target}}"
            tmp=$(mktemp)
            jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
            printf '{{"error":{{"code":"agent_prompt_stalled","message":"stalled"}}}}\n' >&2
            exit 1
            ;;
          stalled_advance_draft_only)
            first_line=$(printf '%s\n' "$text" | head -n 1)
            printf '{secret}\nPrior unrelated output\n\033[1m›\033[0m %s\n  ? for shortcuts\n' "$first_line" >"$state/screen_${{target}}"
            tmp=$(mktemp)
            jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
            printf '{{"error":{{"code":"agent_prompt_stalled","message":"stalled"}}}}\n' >&2
            exit 1
            ;;
          blocked)
            printf '{{"error":{{"code":"agent_blocked","message":"blocked"}}}}\n' >&2
            exit 1
            ;;
          rejected)
            printf '{{"error":{{"code":"pane_closed","message":"pane closed"}}}}\n' >&2
            exit 1
            ;;
        esac
        ;;
    esac
    ;;
esac
"#,
            secret = SECRET_SCREEN_MARKER
        );
        write_exec(&self.bin_dir.join("herdr"), &script);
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
  list)
    if [ ! -f "$state/terminals.json" ]; then
      printf '{"result":{"terminals":[]}}\n'
    else
      cat "$state/terminals.json"
    fi
    ;;
  get)
    addr=$2
    if [ -f "$state/hc_get_fail_${addr}" ]; then
      printf '{"error":{"kind":"host_unavailable","message":"transient hc socket error"}}\n' >&2
      exit 1
    fi
    out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0] // empty' "$state/terminals.json")
    if [ -z "$out" ]; then
      printf '{"error":{"kind":"not_found","message":"no terminal %s"}}\n' "$addr" >&2
      exit 1
    fi
    printf '%s\n' "$out"
    ;;
  read)
    printf '%s\n' "$*" >>"$state/hc_read.log"
    if [ -f "$state/hc_screen_${2:-}" ]; then
      cat "$state/hc_screen_${2:-}"
    else
      printf 'plain placeholder without ANSI\n'
    fi
    ;;
  send)
    addr=$2; text=$3
    mode="ok"
    if [ -f "$state/hc_send_mode_${addr}" ]; then
      mode=$(cat "$state/hc_send_mode_${addr}")
    fi
    case "$mode" in
      ok)
        jq -cn --arg a "$addr" --arg t "$text" '{addr:$a, text:$t}' >>"$state/hc_deliveries"
        tmp=$(mktemp)
        jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .turn = ((.turn // 0) + 1) else . end)' "$state/terminals.json" >"$tmp"
        mv "$tmp" "$state/terminals.json"
        printf '{"started":true}\n'
        ;;
      started_false)
        jq -cn --arg a "$addr" --arg t "$text" '{addr:$a, text:$t}' >>"$state/hc_deliveries"
        tmp=$(mktemp)
        jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .turn = ((.turn // 0) + 1) else . end)' "$state/terminals.json" >"$tmp"
        mv "$tmp" "$state/terminals.json"
        printf '{"started":false}\n'
        ;;
    esac
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("hc"), script);
    }

    fn seed_herdr_agents(&self, agents: Value) {
        atomic_write(
            &self.mock_state.join("agents.json"),
            serde_json::to_string_pretty(&json!({ "result": { "agents": agents } }))
                .unwrap()
                .as_bytes(),
        );
    }

    fn set_herdr_status(&self, pane_id: &str, status: &str) {
        let path = self.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"].as_str() == Some(pane_id) {
                a["agent_status"] = json!(status);
            }
        }
        atomic_write(
            &path,
            serde_json::to_string_pretty(&doc).unwrap().as_bytes(),
        );
    }

    fn seed_hc_terminals(&self, terminals: Value) {
        atomic_write(
            &self.mock_state.join("terminals.json"),
            serde_json::to_string_pretty(&json!({ "result": { "terminals": terminals } }))
                .unwrap()
                .as_bytes(),
        );
    }

    fn herdr_deliveries_for(&self, pane: &str) -> Vec<String> {
        read_ndjson(&self.mock_state.join("herdr_deliveries"))
            .into_iter()
            .filter(|v| v["pane"].as_str() == Some(pane))
            .map(|v| v["text"].as_str().unwrap_or("").to_string())
            .collect()
    }

    fn hc_deliveries_for(&self, addr: &str) -> Vec<String> {
        read_ndjson(&self.mock_state.join("hc_deliveries"))
            .into_iter()
            .filter(|v| v["addr"].as_str() == Some(addr))
            .map(|v| v["text"].as_str().unwrap_or("").to_string())
            .collect()
    }

    fn daemon_pid(&self) -> Option<u32> {
        let out = self.run_manage(&["daemon", "status", "--json"], None);
        if !out.status.success() {
            return None;
        }
        let j: Value = serde_json::from_slice(&out.stdout).ok()?;
        j["data"]["pid"].as_u64().map(|p| p as u32)
    }

    fn kill_daemon_sigkill(&self) {
        if let Some(pid) = self.daemon_pid() {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                let alive = Command::new("kill")
                    .args(["-0", &pid.to_string()])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !alive {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            let _ = fs::remove_file(&self.socket_path);
        }
    }

    fn stop_daemon(&self) {
        let _ = self.run_manage(&["daemon", "stop"], None);
        let deadline = Instant::now() + Duration::from_secs(3);
        while self.socket_path.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn wake_daemon(&self) {
        let out = self.run_manage(&["daemon", "start", "--json"], None);
        assert!(
            out.status.success(),
            "daemon start failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn create_mock_app(
        &self,
        name: &str,
        bundle_id: &str,
        team_id: &str,
        signing_policy: SigningPolicy,
    ) -> PathBuf {
        let app = self.apps_dir.join(format!("{name}.app"));
        let contents = app.join("Contents");
        let macos = contents.join("MacOS");
        fs::create_dir_all(&macos).unwrap();
        let dr = format!(
            "identifier \"{bundle_id}\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \"{team_id}\""
        );
        fs::write(
            contents.join("patmat-mock-bundle.json"),
            serde_json::to_string(&json!({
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
        let exe = macos.join(name);
        fs::write(&exe, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        fs::canonicalize(&app).unwrap()
    }

    fn set_mock_chains(&self, chains: &[(&str, VerifiedChain)]) {
        let map: HashMap<String, VerifiedChain> = chains
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        fs::write(
            self.state_dir.join("test_origin_policy.json"),
            serde_json::to_string(&json!({
                "allow_mock_bundles": true,
                "chains": map,
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn pair_claude_and_deepseek(&self, claude_scope: &str, ds_scope: &str) {
        let claude_ident = patmat::desktop::profile_for_client("claude-desktop")
            .unwrap()
            .expected_identity();
        let ds_ident = patmat::desktop::profile_for_client("deepseek-desktop")
            .unwrap()
            .expected_identity();
        let claude_app = self.create_mock_app(
            "Claude",
            claude_ident.bundle_id,
            claude_ident.team_id,
            claude_ident.signing_policy,
        );
        let ds_app = self.create_mock_app(
            "DeepSeek Harness",
            ds_ident.bundle_id,
            ds_ident.team_id,
            ds_ident.signing_policy,
        );
        let claude_chain = claude_disclaimer_chain(&claude_app, &self.patmat_bin());
        let ds_chain = desktop_common::mock_direct_launch_chain(
            &ds_app,
            ds_ident.bundle_id,
            ds_ident.team_id,
            &self.patmat_bin(),
        );
        self.set_mock_chains(&[
            ("claude-desktop", claude_chain),
            ("deepseek-desktop", ds_chain),
        ]);
        let p1 = self.run_manage(
            &[
                "manage",
                "pair",
                "claude-desktop",
                "--app",
                claude_app.to_str().unwrap(),
                "--scope",
                claude_scope,
                "--json",
            ],
            None,
        );
        assert!(
            p1.status.success(),
            "pair claude-desktop failed: {}",
            String::from_utf8_lossy(&p1.stderr)
        );
        let p2 = self.run_manage(
            &[
                "manage",
                "pair",
                "deepseek-desktop",
                "--app",
                ds_app.to_str().unwrap(),
                "--scope",
                ds_scope,
                "--json",
            ],
            None,
        );
        assert!(
            p2.status.success(),
            "pair deepseek-desktop failed: {}",
            String::from_utf8_lossy(&p2.stderr)
        );
    }

    fn spawn_manage_mcp(&self, client_id: &str) -> McpHandle {
        let mut child = self
            .cmd(&["mcp", "--manage", "--client", client_id])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        McpHandle {
            child,
            stdin,
            stdout,
        }
    }

    fn init_codex_rollout(&self, filename: &str, sid: &str, cwd: &Path) -> PathBuf {
        let p = self.codex_home.join("sessions/2026/12/18").join(filename);
        let line = json!({
            "timestamp": "2026-12-18T00:00:01.000Z",
            "type": "session_meta",
            "payload": {
                "id": sid,
                "cwd": cwd.display().to_string(),
                "cli_version": "0.118.0"
            }
        });
        fs::write(&p, format!("{line}\n")).unwrap();
        p
    }

    fn append_codex_turn(&self, path: &Path, turn_id: &str, marker: &str, final_answer: &str) {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        for ev in [
            json!({
                "timestamp": "2026-12-18T00:01:00.000Z",
                "type": "event_msg",
                "payload": { "type": "task_started", "turn_id": turn_id }
            }),
            json!({
                "timestamp": "2026-12-18T00:01:01.000Z",
                "type": "event_msg",
                "payload": { "type": "user_message", "message": format!("[{marker} from peer] body") }
            }),
            json!({
                "timestamp": "2026-12-18T00:01:05.000Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "phase": "final_answer",
                    "content": [{ "type": "output_text", "text": final_answer }]
                }
            }),
            json!({
                "timestamp": "2026-12-18T00:01:06.000Z",
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": turn_id,
                    "last_agent_message": final_answer
                }
            }),
        ] {
            writeln!(f, "{ev}").unwrap();
        }
        f.flush().unwrap();
    }

    fn assert_zero_secret_in_state_dir(&self) {
        let needle = SECRET_SCREEN_MARKER.as_bytes();
        for entry in fs::read_dir(&self.state_dir).unwrap().flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Ok(bytes) = fs::read(&p) {
                    assert!(
                        !bytes.windows(needle.len()).any(|w| w == needle),
                        "ZERO-PERSISTENCE VIOLATION: screen marker leaked into {}",
                        p.display()
                    );
                }
            }
        }
    }
}

impl Drop for RecoverySandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

struct McpHandle {
    child: Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
}

impl McpHandle {
    fn send(&mut self, msg: &Value) {
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("invalid MCP JSON ({e}): {line:?}"))
    }

    fn initialize(&mut self) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0" }
            }
        }));
        self.recv()
    }

    fn tools_list(&mut self, id: u64) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/list",
            "params": {}
        }));
        self.recv()
    }

    fn call_tool(&mut self, id: u64, name: &str, arguments: Value) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }));
        self.recv()
    }

    fn close(mut self) {
        drop(self.stdin);
        let _ = self.child.wait();
    }
}

struct RawIpc {
    reader: BufReader<UnixStream>,
    writer: BufWriter<UnixStream>,
    next_id: u64,
}

impl RawIpc {
    fn connect(socket_path: &Path, kind: ClientKind) -> Self {
        let stream = UnixStream::connect(socket_path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let wstream = stream.try_clone().unwrap();
        let mut ipc = RawIpc {
            reader: BufReader::new(stream),
            writer: BufWriter::new(wstream),
            next_id: 1,
        };
        let hello = ipc.call(
            "hello",
            serde_json::to_value(HelloParams {
                proto: PROTO_VERSION,
                client_version: "0.1.0".into(),
                client_kind: kind,
                capabilities: Vec::new(),
            })
            .unwrap(),
        );
        assert!(hello.error.is_none(), "hello failed: {hello:?}");
        ipc
    }

    fn call(&mut self, method: &str, params: Value) -> RpcResponse {
        let id = self.next_id;
        self.next_id += 1;
        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: Value::from(id),
            method: method.into(),
            params,
        };
        let bytes = serde_json::to_vec(&req).unwrap();
        write_frame(&mut self.writer, &bytes).unwrap();
        let resp_bytes = read_frame(&mut self.reader, 1_048_576).unwrap().unwrap();
        serde_json::from_slice(&resp_bytes).unwrap()
    }
}

fn claude_disclaimer_chain(app_path: &Path, patmat_bin: &Path) -> VerifiedChain {
    let canonical_app = fs::canonicalize(app_path).unwrap_or_else(|_| app_path.to_path_buf());
    let disclaimer_exe =
        canonical_app.join(patmat::desktop::claude::DISCLAIMER_HELPER_RELATIVE_PATH);
    let peer_exe = fs::canonicalize(patmat_bin).unwrap_or_else(|_| patmat_bin.to_path_buf());
    let peer_ctx = patmat::desktop::PeerArgvContext {
        canonical_peer_executable: &peer_exe,
        trusted_patmat_executable: &peer_exe,
    };
    let disclaimer_str = disclaimer_exe.to_string_lossy().into_owned();
    let peer_str = peer_exe.to_string_lossy().into_owned();
    let role = patmat::desktop::classify_process_argv_with_peer(
        &disclaimer_exe,
        &[
            &disclaimer_str,
            "--pgroup",
            "--",
            &peer_str,
            "mcp",
            "--manage",
            "--client",
            patmat::desktop::claude::CLIENT_ID,
        ],
        Some(&peer_ctx),
        |p| Some(p.to_path_buf()),
    );
    let sig = desktop_common::mock_signed_sig(
        patmat::desktop::claude::DISCLAIMER_HELPER_SIGNING_ID,
        patmat::desktop::claude::EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
        false,
    );
    let helper =
        desktop_common::mock_process_node_with_role(0, 0, 0, disclaimer_exe, true, sig, role);
    desktop_common::mock_helper_launch_chain(
        &canonical_app,
        patmat::desktop::claude::EXPECTED_BUNDLE_ID,
        patmat::desktop::claude::EXPECTED_TEAM_ID,
        vec![helper],
        patmat_bin,
    )
}

fn atomic_write(path: &Path, bytes: &[u8]) {
    let tmp = path.with_extension("tmp.write");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, path).unwrap();
}

fn write_exec(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn read_ndjson(path: &Path) -> Vec<Value> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect()
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(35));
    }
    pred()
}

fn make_herdr_agent(
    pane: &str,
    name: &str,
    kind: &str,
    status: &str,
    sid: &str,
    cwd: &Path,
) -> Value {
    json!({
        "pane_id": pane,
        "name": name,
        "agent": kind,
        "agent_status": status,
        "cwd": cwd.display().to_string(),
        "tab_id": format!("tab-{name}"),
        "terminal_id": format!("term-{pane}"),
        "state_change_seq": 1,
        "agent_session": {
            "agent": kind,
            "kind": "id",
            "value": sid,
            "source": format!("herdr:{kind}")
        },
        "tokens": { "name": name, "short": name, "role": "dev" }
    })
}

fn make_hc_terminal(addr: &str, name: &str, pid: u32, created_ms: i64, cwd: &Path) -> Value {
    json!({
        "address": addr,
        "name": addr,
        "state": "live",
        "reported": true,
        "turn": 1,
        "pid": pid,
        "created_ms": created_ms,
        "cwd": cwd.display().to_string(),
        "foreground": { "name": "claude", "cwd": cwd.display().to_string() },
        "status": { "app": "claude", "state": "idle" },
        "labels": { "patmat.name": name, "patmat.short": name, "patmat.role": "dev" }
    })
}

// ---------------------------------------------------------------------------
// AC1: Restart recovery, invalidation, batch traceability, unreachable vs exit
// ---------------------------------------------------------------------------

#[test]
fn issue42_ac1_restart_recovery_invalidation_batch_traceability_unreachable_and_exit() {
    let sb = RecoverySandbox::new();
    sb.seed_herdr_agents(json!([
        make_herdr_agent(
            "w1:p1",
            "alice",
            "claude",
            "idle",
            "sess-alice",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p2",
            "bob",
            "claude",
            "working",
            "sess-bob",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p3",
            "carol",
            "claude",
            "idle",
            "sess-carol",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p4",
            "dave",
            "claude",
            "idle",
            "sess-dave",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p5",
            "charlie",
            "claude",
            "idle",
            "sess-charlie-v1",
            &sb.project_dir
        )
    ]));
    sb.pair_claude_and_deepseek("full", "full");

    // 1. Admission SQLite write-failure (`BEFORE INSERT ON delivery_queue` trigger) -> exit 10
    //    (`store_failure`), ZERO host calls, ZERO rows in DB, never resurrects after restart.
    {
        let store = Store::open(&sb.state_dir, 1_797_500_000_000).unwrap();
        store
            .connection()
            .execute_batch(
                "CREATE TRIGGER fail_delivery_queue_insert
                 BEFORE INSERT ON delivery_queue
                 BEGIN
                     SELECT RAISE(ABORT, 'simulated disk full');
                 END;",
            )
            .unwrap();
    }
    let failed_admit = sb.run_herdr(
        "w1:p1",
        &["ask", "bob", "--json"],
        Some("FAILED_ADMIT_BODY"),
    );
    assert_eq!(
        failed_admit.status.code(),
        Some(10),
        "failed enqueue must exit 10: stdout={} stderr={}",
        String::from_utf8_lossy(&failed_admit.stdout),
        String::from_utf8_lossy(&failed_admit.stderr)
    );
    assert_eq!(sb.herdr_deliveries_for("w1:p2").len(), 0);
    {
        let store = Store::open(&sb.state_dir, 1_797_500_000_000).unwrap();
        let dq_n: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM delivery_queue", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            dq_n, 0,
            "failed enqueue must leave zero delivery_queue rows"
        );
        store
            .connection()
            .execute_batch("DROP TRIGGER fail_delivery_queue_insert;")
            .unwrap();
    }

    // 2. While `bob` is `working`, build 4 distinct pre-restart states:
    //    - `orig_replaced` -> explicitly replaced by `survivor_ask`
    //    - `cancelled_tell` -> explicitly cancelled by sender
    //    - `revoked_mgmt` -> cancelled when `claude-desktop` is revoked
    //    - `survivor_tell` -> definitely-unsent peer item that will merge with `survivor_ask`
    let ask1 = sb.run_herdr(
        "w1:p1",
        &["ask", "bob", "--json"],
        Some("ORIG_REPLACED_BODY"),
    );
    assert_eq!(ask1.status.code(), Some(0));
    let orig_replaced = serde_json::from_slice::<Value>(&ask1.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask2 = sb.run_herdr(
        "w1:p1",
        &["ask", "bob", "--replace", "--json"],
        Some("SURVIVOR_ASK_BODY"),
    );
    assert_eq!(ask2.status.code(), Some(0));
    let survivor_ask = serde_json::from_slice::<Value>(&ask2.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(orig_replaced, survivor_ask);

    let t_cancel = sb.run_herdr(
        "w1:p3",
        &["tell", "bob", "--json"],
        Some("CANCELLED_TELL_BODY"),
    );
    assert_eq!(t_cancel.status.code(), Some(0));
    let cancelled_tell = serde_json::from_slice::<Value>(&t_cancel.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let cancel_out = sb.run_herdr("w1:p3", &["cancel", &cancelled_tell, "--json"], None);
    assert!(cancel_out.status.success());

    let revoked_mgmt = {
        let mut mcp = sb.spawn_manage_mcp("claude-desktop");
        let _ = mcp.initialize();
        let res = mcp.call_tool(
            2,
            "ask_agent",
            json!({ "to": "herdr/main/bob", "body": "REVOKED_MGMT_BODY" }),
        );
        assert_eq!(res["result"]["isError"], false, "ask_agent failed: {res}");
        let id = res["result"]["structuredContent"]["data"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        mcp.close();
        id
    };
    let rev = sb.run_manage(&["manage", "revoke", "claude-desktop", "--json"], None);
    assert!(rev.status.success());

    let t_surv = sb.run_herdr(
        "w1:p4",
        &["tell", "bob", "--json"],
        Some("SURVIVOR_TELL_BODY"),
    );
    assert_eq!(t_surv.status.code(), Some(0));
    let survivor_tell = serde_json::from_slice::<Value>(&t_surv.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(sb.herdr_deliveries_for("w1:p2").len(), 0);

    // 3. Hard-kill (`SIGKILL`) & restart daemon while `bob` is STILL `working`.
    //    Verify ONLY `survivor_ask` and `survivor_tell` stay `queued`; invalidated items NEVER
    //    resurrect!
    sb.kill_daemon_sigkill();
    sb.wake_daemon();
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert_eq!(
            store.get_queue_item(&orig_replaced).unwrap().unwrap().state,
            QueueItemState::Replaced
        );
        assert_eq!(
            store
                .get_queue_item(&cancelled_tell)
                .unwrap()
                .unwrap()
                .state,
            QueueItemState::Cancelled
        );
        assert_eq!(
            store.get_queue_item(&revoked_mgmt).unwrap().unwrap().state,
            QueueItemState::Cancelled
        );
        assert_eq!(
            store.get_queue_item(&survivor_ask).unwrap().unwrap().state,
            QueueItemState::Queued
        );
        assert_eq!(
            store.get_queue_item(&survivor_tell).unwrap().unwrap().state,
            QueueItemState::Queued
        );
    }

    // 4. Flip `bob` to `idle` -> restarted daemon delivers `[survivor_ask, survivor_tell]` as ONE
    //    merged batch; exact host receive count == 1; ZERO invalidated bodies delivered; both items
    //    remain individually traceable via `batch_id`, `batch_index`, `batch_size`.
    sb.set_herdr_status("w1:p2", "idle");
    assert!(
        wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p2").len() == 1
        }),
        "expected exactly 1 merged batch delivery to bob, got {:?}",
        sb.herdr_deliveries_for("w1:p2")
    );
    thread::sleep(Duration::from_millis(200));
    let bob_delivs = sb.herdr_deliveries_for("w1:p2");
    assert_eq!(
        bob_delivs.len(),
        1,
        "no resurrected items may deliver: {bob_delivs:?}"
    );
    let merged_text = &bob_delivs[0];
    assert!(merged_text.contains("SURVIVOR_ASK_BODY"));
    assert!(merged_text.contains("SURVIVOR_TELL_BODY"));
    assert!(!merged_text.contains("FAILED_ADMIT_BODY"));
    assert!(!merged_text.contains("ORIG_REPLACED_BODY"));
    assert!(!merged_text.contains("CANCELLED_TELL_BODY"));
    assert!(!merged_text.contains("REVOKED_MGMT_BODY"));

    // Verify per-item batch traceability via both `patmat result --json` (for `ask`) and SQLite
    // `delivery_queue` + `deliveries.evidence_json` (for both `ask` and delivered one-way `tell`).
    let res_ask = sb.run_herdr("w1:p1", &["result", &survivor_ask, "--json"], None);
    assert!(res_ask.status.success());
    let res_ask_j: Value = serde_json::from_slice(&res_ask.stdout).unwrap();
    let bid_a = res_ask_j["data"]["batch"]["batch_id"].as_str().unwrap();
    assert_eq!(res_ask_j["data"]["batch"]["batch_size"], 2);
    assert_eq!(res_ask_j["data"]["batch"]["batch_index"], 1);
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let q_ask = store.get_queue_item(&survivor_ask).unwrap().unwrap();
        let q_tell = store.get_queue_item(&survivor_tell).unwrap().unwrap();
        assert_eq!(q_ask.batch_id.as_deref(), Some(bid_a));
        assert_eq!(q_tell.batch_id.as_deref(), Some(bid_a));
        assert_eq!(q_ask.batch_size, Some(2));
        assert_eq!(q_ask.batch_index, Some(1));
        assert_eq!(q_tell.batch_size, Some(2));
        assert_eq!(q_tell.batch_index, Some(2));
        assert_eq!(q_ask.batch_marker, q_tell.batch_marker);
    }

    // 5. Crash AFTER send-claim (`test_crash_after_claim.flag`) on a merged 2-item peer batch:
    //    BOTH items recover as `delivery_unknown` (ZERO resend!), BOTH preserve `batch_id`/`batch_index`,
    //    and `bob` stays paused until BOTH pending unknown items are resolved.
    sb.set_herdr_status("w1:p2", "working");
    let bc1 = sb.run_herdr("w1:p1", &["ask", "bob", "--json"], Some("BATCH_CRASH_1"));
    assert_eq!(bc1.status.code(), Some(0));
    let bc1_id = serde_json::from_slice::<Value>(&bc1.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let bc2 = sb.run_herdr("w1:p4", &["tell", "bob", "--json"], Some("BATCH_CRASH_2"));
    assert_eq!(bc2.status.code(), Some(0));
    let bc2_id = serde_json::from_slice::<Value>(&bc2.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let prev_pid = sb.daemon_pid().expect("daemon pid must exist");
    fs::write(sb.state_dir.join("test_crash_after_claim.flag"), "1").unwrap();
    sb.set_herdr_status("w1:p2", "idle");
    assert!(
        wait_until(Duration::from_secs(6), || {
            !Command::new("kill")
                .args(["-0", &prev_pid.to_string()])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }),
        "daemon must crash immediately after claiming merged batch"
    );
    let _ = fs::remove_file(&sb.socket_path);
    sb.wake_daemon();

    // Exact host receive count on `bob` MUST STILL BE 1 (zero duplicate/auto-resend!).
    assert_eq!(sb.herdr_deliveries_for("w1:p2").len(), 1);
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let q1 = store.get_queue_item(&bc1_id).unwrap().unwrap();
        let q2 = store.get_queue_item(&bc2_id).unwrap().unwrap();
        assert_eq!(q1.state, QueueItemState::DeliveryUnknown);
        assert_eq!(q2.state, QueueItemState::DeliveryUnknown);
        assert!(q1.batch_id.is_some());
        assert_eq!(q1.batch_id, q2.batch_id);
        assert_eq!(q1.batch_size, Some(2));
        assert_eq!(q1.batch_index, Some(1));
        assert_eq!(q2.batch_size, Some(2));
        assert_eq!(q2.batch_index, Some(2));
        assert_eq!(
            store
                .get_delivery_resolution(&bc1_id)
                .unwrap()
                .unwrap()
                .resolution_state,
            ResolutionState::Pending
        );
        assert_eq!(
            store
                .get_delivery_resolution(&bc2_id)
                .unwrap()
                .unwrap()
                .resolution_state,
            ResolutionState::Pending
        );
        let tqs = store
            .get_target_queue_state(&q1.target_instance_id)
            .unwrap()
            .unwrap();
        assert_eq!(tqs.paused_reason.as_deref(), Some("delivery_unknown"));
    }

    // Resolving ONLY item 1 of the crashed batch keeps `bob` paused with `remaining_paused_item_id == bc2_id`;
    // resolving item 2 unpauses `bob`!
    let r1 = sb.run_manage(
        &[
            "manage",
            "resolve-delivery",
            &bc1_id,
            "--action",
            "abandon",
            "--json",
        ],
        None,
    );
    assert!(
        r1.status.success(),
        "r1 stderr: {}",
        String::from_utf8_lossy(&r1.stderr)
    );
    let r1_j: Value = serde_json::from_slice(&r1.stdout).unwrap();
    assert_eq!(r1_j["data"]["target_unpaused"], false);
    assert_eq!(r1_j["data"]["remaining_paused_item_id"], bc2_id);

    let r2 = sb.run_manage(
        &[
            "manage",
            "resolve-delivery",
            &bc2_id,
            "--action",
            "abandon",
            "--json",
        ],
        None,
    );
    assert!(r2.status.success());
    let r2_j: Value = serde_json::from_slice(&r2.stdout).unwrap();
    assert_eq!(r2_j["data"]["target_unpaused"], true);
    assert!(r2_j["data"]["remaining_paused_item_id"].is_null());

    // 6. Transient unreachable across daemon restart MUST NOT mark `charlie` exited; delivers once
    //    reachable again (exact count == 1).
    fs::write(sb.mock_state.join("get_fail_w1:p5"), "1").unwrap();
    let u_ask = sb.run_herdr(
        "w1:p1",
        &["ask", "charlie", "--json"],
        Some("UNREACHABLE_RECOVER"),
    );
    assert_eq!(u_ask.status.code(), Some(0));
    let u_id = serde_json::from_slice::<Value>(&u_ask.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(sb.herdr_deliveries_for("w1:p5").len(), 0);

    // Restart while STILL unreachable -> stays `queued`, `instances.ended_at` stays NULL!
    sb.kill_daemon_sigkill();
    sb.wake_daemon();
    thread::sleep(Duration::from_millis(200));
    let charlie_v1_inst_id = {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let q = store.get_queue_item(&u_id).unwrap().unwrap();
        assert_eq!(q.state, QueueItemState::Queued);
        assert_eq!(q.defer_reason, Some(DeliveryDeferReason::TargetUnreachable));
        let inst = store.get_instance(&q.target_instance_id).unwrap().unwrap();
        assert!(
            inst.ended_at.is_none(),
            "transient unreachable MUST NOT mark instance exited"
        );
        q.target_instance_id
    };
    assert_eq!(sb.herdr_deliveries_for("w1:p5").len(), 0);

    // Restore reachability -> delivers to original `sess-charlie-v1` (exact count == 1)!
    fs::remove_file(sb.mock_state.join("get_fail_w1:p5")).unwrap();
    assert!(
        wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p5").len() == 1
        }),
        "charlie must receive queued item once reachable again"
    );
    assert!(sb.herdr_deliveries_for("w1:p5")[0].contains("UNREACHABLE_RECOVER"));

    // 7. Confirmed exit across restart + same-name reopened replacement (`sess-charlie-v2`):
    //    queued item MUST terminate as `ended_target_gone` and NEVER dispatch to `sess-charlie-v2`!
    sb.set_herdr_status("w1:p5", "working");
    let e_ask = sb.run_herdr(
        "w1:p1",
        &["ask", "charlie", "--json"],
        Some("MUST_NOT_HIT_V2"),
    );
    assert_eq!(e_ask.status.code(), Some(0));
    let e_id = serde_json::from_slice::<Value>(&e_ask.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.stop_daemon();
    // Replace `charlie` (`w1:p5`) with same-name reopened incarnation `sess-charlie-v2` (idle).
    sb.seed_herdr_agents(json!([
        make_herdr_agent(
            "w1:p1",
            "alice",
            "claude",
            "idle",
            "sess-alice",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p2",
            "bob",
            "claude",
            "idle",
            "sess-bob",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p3",
            "carol",
            "claude",
            "idle",
            "sess-carol",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p4",
            "dave",
            "claude",
            "idle",
            "sess-dave",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p5",
            "charlie",
            "claude",
            "idle",
            "sess-charlie-v2",
            &sb.project_dir
        )
    ]));
    sb.wake_daemon();

    assert!(
        wait_until(Duration::from_secs(6), || {
            Store::open_readonly(&sb.state_dir)
                .ok()
                .and_then(|s| s.get_queue_item(&e_id).ok().flatten())
                .is_some_and(|q| q.state == QueueItemState::EndedTargetGone)
        }),
        "confirmed exit across restart must end queued item as ended_target_gone"
    );
    thread::sleep(Duration::from_millis(200));
    // Host receive count on `w1:p5` MUST remain strictly 1 (ZERO delivery to `sess-charlie-v2`)!
    assert_eq!(sb.herdr_deliveries_for("w1:p5").len(), 1);
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert!(
            store
                .get_instance(&charlie_v1_inst_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_some()
        );
    }
}

// ---------------------------------------------------------------------------
// AC2: Dual-host pause isolation, auto-verification (screen & Codex), wait timeout
// ---------------------------------------------------------------------------

#[test]
fn issue42_ac2_unknown_pause_isolation_auto_verify_screen_codex_and_wait_timeout() {
    let sb = RecoverySandbox::new();
    let codex_rollout =
        sb.init_codex_rollout("rollout-codex-ac2.jsonl", CODEX_TARGET_SID, &sb.project_dir);

    sb.seed_herdr_agents(json!([
        make_herdr_agent(
            "w1:p1",
            "alice",
            "claude",
            "idle",
            "sess-alice",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p2",
            "target_a",
            "claude",
            "idle",
            "sess-a",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p3",
            "target_b",
            "claude",
            "idle",
            "sess-b",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p4",
            "target_c",
            "claude",
            "idle",
            "sess-c",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p5",
            "codex_w",
            "codex",
            "idle",
            CODEX_TARGET_SID,
            &sb.project_dir
        )
    ]));
    sb.seed_hc_terminals(json!([
        make_hc_terminal("t1", "hc_alice", 7101, 1_700_000_101_000, &sb.project_dir),
        make_hc_terminal("t2", "hc_a", 7102, 1_700_000_102_000, &sb.project_dir),
        make_hc_terminal("t3", "hc_b", 7103, 1_700_000_103_000, &sb.project_dir)
    ]));

    // 1. `herdr`: Marker ONLY in unsent draft (`stalled_advance_draft_only`) -> auto-verification
    //    MUST stay `inconclusive` (`marker_only_in_draft == true`, `input_submitted == false`),
    //    pause ONLY `target_a`, while `target_b` delivers normally!
    fs::write(
        sb.mock_state.join("prompt_mode_w1:p2"),
        "stalled_advance_draft_only",
    )
    .unwrap();
    let unk_a = sb.run_herdr(
        "w1:p1",
        &["ask", "target_a", "--json"],
        Some("DRAFT_ONLY_BODY"),
    );
    assert_eq!(unk_a.status.code(), Some(7));
    let unk_a_id = serde_json::from_slice::<Value>(&unk_a.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::remove_file(sb.mock_state.join("prompt_mode_w1:p2")).unwrap();

    // Subsequent item on `target_a` queues behind pause (ZERO extra host delivery!).
    let q_after_a = sb.run_herdr(
        "w1:p1",
        &["tell", "target_a", "--json"],
        Some("BEHIND_PAUSE_A"),
    );
    assert_eq!(q_after_a.status.code(), Some(0));
    let q_after_a_id = serde_json::from_slice::<Value>(&q_after_a.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // `target_b` continues delivering normally without being affected by `target_a`'s pause!
    let ok_b = sb.run_herdr("w1:p1", &["ask", "target_b", "--json"], Some("TARGET_B_OK"));
    assert_eq!(ok_b.status.code(), Some(0));
    assert_eq!(sb.herdr_deliveries_for("w1:p3").len(), 1);
    assert_eq!(sb.herdr_deliveries_for("w1:p2").len(), 1);

    // 2. `--wait` on `unk_a_id` preserves exit 7 (`delivery_unknown`, ruling #221), AND an actual
    //    `--wait 1` timeout on the queued subsequent item `q_after_a_id` (`wait_timeout`, exit 6,
    //    `timed_out == true`) MUST NEVER unpause `target_a`!
    let wait_unk = sb.run_herdr(
        "w1:p1",
        &["result", &unk_a_id, "--wait", "1", "--json"],
        None,
    );
    assert_eq!(wait_unk.status.code(), Some(7));
    let wt_j: Value = serde_json::from_slice(&wait_unk.stdout).unwrap();
    assert_eq!(wt_j["error"]["code"], "delivery_unknown");
    assert_eq!(wt_j["data"]["delivery"], "unknown");
    assert_eq!(
        wt_j["data"]["delivery_resolution"]["resolution_state"],
        "pending"
    );
    assert_eq!(
        wt_j["data"]["delivery_resolution"]["auto_verification"]["verdict"],
        "inconclusive"
    );
    assert_eq!(
        wt_j["data"]["delivery_resolution"]["auto_verification"]["marker_only_in_draft"],
        true
    );
    assert_eq!(
        wt_j["data"]["delivery_resolution"]["auto_verification"]["input_submitted"],
        false
    );

    let wait_queued_to = sb.run_herdr(
        "w1:p1",
        &["result", &q_after_a_id, "--wait", "1", "--json"],
        None,
    );
    assert_eq!(wait_queued_to.status.code(), Some(8));
    let wqt_j: Value = serde_json::from_slice(&wait_queued_to.stdout).unwrap();
    assert_eq!(wqt_j["error"]["code"], "wait_timeout");
    assert_eq!(wqt_j["data"]["timed_out"], true);
    assert_eq!(wqt_j["data"]["queue_state"], "queued");
    // `q_after_a_id` is STILL `queued` and `target_a` is STILL paused!
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let qa = store.get_queue_item(&q_after_a_id).unwrap().unwrap();
        assert_eq!(qa.state, QueueItemState::Queued);
        let tqs = store
            .get_target_queue_state(&qa.target_instance_id)
            .unwrap()
            .unwrap();
        assert_eq!(tqs.paused_reason.as_deref(), Some("delivery_unknown"));
    }
    assert_eq!(sb.herdr_deliveries_for("w1:p2").len(), 1);

    // 3. `hc` dual-host pause isolation: `started_false` on `hc_a` pauses ONLY `hc_a`, while
    //    `hc_b` delivers normally, and `--wait 1` timeout on `hc_a` never unpauses `hc_a`.
    fs::write(sb.mock_state.join("hc_send_mode_t2"), "started_false").unwrap();
    let hc_unk = sb.run_hc("t1", &["ask", "hc_a", "--json"], Some("HC_UNKNOWN_A"));
    assert_eq!(hc_unk.status.code(), Some(7));
    let hc_unk_id = serde_json::from_slice::<Value>(&hc_unk.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::remove_file(sb.mock_state.join("hc_send_mode_t2")).unwrap();

    let hc_after = sb.run_hc("t1", &["tell", "hc_a", "--json"], Some("HC_BEHIND_PAUSE"));
    assert_eq!(hc_after.status.code(), Some(0));
    let hc_after_id = serde_json::from_slice::<Value>(&hc_after.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let hc_ok_b = sb.run_hc("t1", &["ask", "hc_b", "--json"], Some("HC_B_UNAFFECTED"));
    assert_eq!(hc_ok_b.status.code(), Some(0));
    assert_eq!(sb.hc_deliveries_for("t3").len(), 1);
    assert_eq!(sb.hc_deliveries_for("t2").len(), 1);

    let hc_wait = sb.run_hc("t1", &["result", &hc_unk_id, "--wait", "1", "--json"], None);
    assert_eq!(hc_wait.status.code(), Some(7));
    let hc_q_wait = sb.run_hc(
        "t1",
        &["result", &hc_after_id, "--wait", "1", "--json"],
        None,
    );
    assert_eq!(hc_q_wait.status.code(), Some(8));
    let hcq_j: Value = serde_json::from_slice(&hc_q_wait.stdout).unwrap();
    assert_eq!(hcq_j["data"]["timed_out"], true);
    assert_eq!(hcq_j["data"]["queue_state"], "queued");
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert_eq!(
            store.get_queue_item(&hc_after_id).unwrap().unwrap().state,
            QueueItemState::Queued
        );
    }

    // 4. Automatic verification by `(original_instance, submitted input_marker, seq advance)`:
    //    `stalled_advance_submitted` on `target_c` puts exact marker in submitted history above
    //    the composer box -> immediate automatic verification confirms receipt WITHOUT forging
    //    host receipt (`deliveries.state == 'unknown'`, `receipt == false`), unpauses `target_c`,
    //    and allows subsequent item on `target_c` to deliver immediately!
    fs::write(
        sb.mock_state.join("prompt_mode_w1:p4"),
        "stalled_advance_submitted",
    )
    .unwrap();
    let auto_c = sb.run_herdr(
        "w1:p1",
        &["ask", "target_c", "--json"],
        Some("AUTO_VERIFY_C"),
    );
    assert_eq!(
        auto_c.status.code(),
        Some(0),
        "auto-verified delivery_unknown should succeed without blocking: stdout={} stderr={}",
        String::from_utf8_lossy(&auto_c.stdout),
        String::from_utf8_lossy(&auto_c.stderr)
    );
    let auto_c_j: Value = serde_json::from_slice(&auto_c.stdout).unwrap();
    let auto_c_id = auto_c_j["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(auto_c_j["data"]["delivery"], "unknown");
    assert_eq!(
        auto_c_j["data"]["delivery_resolution"]["resolution_state"],
        "auto_confirmed_received"
    );
    assert_eq!(
        auto_c_j["data"]["delivery_resolution"]["resolution_source"],
        "auto_verified"
    );
    assert_eq!(
        auto_c_j["data"]["delivery_resolution"]["host_receipt_recorded"],
        false
    );
    assert_eq!(
        auto_c_j["data"]["delivery_resolution"]["auto_verification"]["original_instance_verified"],
        true
    );
    assert_eq!(
        auto_c_j["data"]["delivery_resolution"]["auto_verification"]["input_submitted"],
        true
    );
    assert_eq!(
        auto_c_j["data"]["delivery_resolution"]["auto_verification"]["turn_or_seq_advanced"],
        true
    );
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let (d_state, _hc, ev_raw) = store.get_delivery_evidence(&auto_c_id).unwrap().unwrap();
        assert_eq!(d_state, "unknown");
        let ev: Value = serde_json::from_str(ev_raw.as_deref().unwrap()).unwrap();
        assert_eq!(ev["receipt"], false);
    }
    fs::remove_file(sb.mock_state.join("prompt_mode_w1:p4")).unwrap();
    let next_c = sb.run_herdr(
        "w1:p1",
        &["tell", "target_c", "--json"],
        Some("NEXT_AFTER_AUTO_C"),
    );
    assert_eq!(next_c.status.code(), Some(0));
    assert_eq!(sb.herdr_deliveries_for("w1:p4").len(), 2);

    // 5. Automatic verification via Codex rollout JSONL match across restart:
    //    First trigger `stalled_advance` (no screen marker!) on `codex_w` -> paused (`inconclusive`),
    //    queue a follow-up item `after_codex`. Then append the real Codex turn matching `input_marker`
    //    and restart daemon -> startup auto-verification matches Codex transcript, auto-confirms
    //    WITHOUT forging host receipt, unpauses `codex_w`, and delivers `after_codex`!
    fs::write(sb.mock_state.join("prompt_mode_w1:p5"), "stalled_advance").unwrap();
    let cx_unk = sb.run_herdr(
        "w1:p1",
        &["ask", "codex_w", "--json"],
        Some("CODEX_UNK_BODY"),
    );
    assert_eq!(cx_unk.status.code(), Some(7));
    let cx_unk_id = serde_json::from_slice::<Value>(&cx_unk.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::remove_file(sb.mock_state.join("prompt_mode_w1:p5")).unwrap();

    let after_cx = sb.run_herdr(
        "w1:p1",
        &["tell", "codex_w", "--json"],
        Some("AFTER_CODEX_AUTO"),
    );
    assert_eq!(after_cx.status.code(), Some(0));
    let after_cx_id = serde_json::from_slice::<Value>(&after_cx.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let cx_marker = {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        store
            .get_queue_item(&cx_unk_id)
            .unwrap()
            .unwrap()
            .input_marker
    };
    assert_eq!(sb.herdr_deliveries_for("w1:p5").len(), 1);
    sb.append_codex_turn(&codex_rollout, "turn_42_verified", &cx_marker, "CODEX_DONE");
    sb.stop_daemon();
    sb.wake_daemon();

    assert!(
        wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p5").len() == 2
                && Store::open_readonly(&sb.state_dir)
                    .ok()
                    .and_then(|s| s.get_queue_item(&after_cx_id).ok().flatten())
                    .is_some_and(|q| q.state == QueueItemState::Delivered)
        }),
        "startup Codex auto-verification must unpause codex_w and deliver after_cx: delivs={:?} res={:?} item={:?}",
        sb.herdr_deliveries_for("w1:p5"),
        Store::open_readonly(&sb.state_dir)
            .ok()
            .and_then(|s| s.get_delivery_resolution(&cx_unk_id).ok().flatten()),
        Store::open_readonly(&sb.state_dir)
            .ok()
            .and_then(|s| s.get_queue_item(&cx_unk_id).ok().flatten())
    );
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let res = store.get_delivery_resolution(&cx_unk_id).unwrap().unwrap();
        assert_eq!(res.resolution_state, ResolutionState::AutoConfirmedReceived);
        assert_eq!(res.resolution_source, Some(ResolutionSource::AutoVerified));
        let (d_state, _hc, ev_raw) = store.get_delivery_evidence(&cx_unk_id).unwrap().unwrap();
        assert_eq!(d_state, "unknown");
        let ev: Value = serde_json::from_str(ev_raw.as_deref().unwrap()).unwrap();
        assert_eq!(ev["receipt"], false);
    }

    // 6. Zero screen text leaked into SQLite / WAL / logs!
    sb.assert_zero_secret_in_state_dir();
}

// ---------------------------------------------------------------------------
// AC3: Auth boundaries, CLI + Full MCP resolve_delivery, all 3 decisions & ordering
// ---------------------------------------------------------------------------

#[test]
fn issue42_ac3_resolve_delivery_auth_boundaries_and_all_three_decisions() {
    let sb = RecoverySandbox::new();
    sb.seed_herdr_agents(json!([
        make_herdr_agent(
            "w1:p1",
            "alice",
            "claude",
            "idle",
            "sess-alice",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p2",
            "target_a",
            "claude",
            "idle",
            "sess-a",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p3",
            "target_b",
            "claude",
            "idle",
            "sess-b",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p4",
            "target_c",
            "claude",
            "idle",
            "sess-c",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p5",
            "target_d",
            "claude",
            "idle",
            "sess-d",
            &sb.project_dir
        )
    ]));
    // Enable private file-relay & loopback HTTP in isolated test config to verify both reject
    // `resolve_delivery` even when enabled!
    fs::write(
        sb.config_dir.join("config.toml"),
        concat!(
            "[relay]\n",
            "enabled = true\n",
            "allowed_hosts = [\"herdr\"]\n\n",
            "[network]\n",
            "enabled = true\n",
            "listen = \"127.0.0.1:0\"\n",
            "max_body_bytes = 4096\n"
        ),
    )
    .unwrap();
    // Pair `claude-desktop` as `legacy` first to verify legacy cannot resolve, and `deepseek-desktop`
    // as `full` (ambiguous origin -> requires local confirmation on sensitive ops!).
    sb.pair_claude_and_deepseek("legacy", "full");

    // Trigger `delivery_unknown` on `target_a`, `target_b`, `target_c`, `target_d`.
    for pane in ["w1:p2", "w1:p3", "w1:p4", "w1:p5"] {
        fs::write(
            sb.mock_state.join(format!("prompt_mode_{pane}")),
            "stalled_advance",
        )
        .unwrap();
    }
    let ask_a = sb.run_herdr(
        "w1:p1",
        &["ask", "target_a", "--json"],
        Some("BODY_CONFIRM_A"),
    );
    assert_eq!(ask_a.status.code(), Some(7));
    let id_a = serde_json::from_slice::<Value>(&ask_a.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_b = sb.run_herdr(
        "w1:p1",
        &["ask", "target_b", "--json"],
        Some("BODY_ABANDON_B"),
    );
    assert_eq!(ask_b.status.code(), Some(7));
    let id_b = serde_json::from_slice::<Value>(&ask_b.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_c = sb.run_herdr(
        "w1:p1",
        &["ask", "target_c", "--json"],
        Some("BODY_REDISPATCH_C"),
    );
    assert_eq!(ask_c.status.code(), Some(7));
    let id_c = serde_json::from_slice::<Value>(&ask_c.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_d = sb.run_herdr(
        "w1:p1",
        &["ask", "target_d", "--json"],
        Some("BODY_OP_SELECT_D"),
    );
    assert_eq!(ask_d.status.code(), Some(7));
    let ask_d_j: Value = serde_json::from_slice(&ask_d.stdout).unwrap();
    let id_d = ask_d_j["error"]["request_id"].as_str().unwrap().to_string();
    let op_d = ask_d_j["error"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();

    for pane in ["w1:p2", "w1:p3", "w1:p4", "w1:p5"] {
        fs::remove_file(sb.mock_state.join(format!("prompt_mode_{pane}"))).unwrap();
    }

    // Queue dependent subsequent items behind each paused target!
    let after_a = sb.run_herdr(
        "w1:p1",
        &["tell", "target_a", "--json"],
        Some("AFTER_A_TELL"),
    );
    assert_eq!(after_a.status.code(), Some(0));
    let after_b = sb.run_herdr(
        "w1:p1",
        &["tell", "target_b", "--json"],
        Some("AFTER_B_TELL"),
    );
    assert_eq!(after_b.status.code(), Some(0));
    let dep_c = sb.run_herdr(
        "w1:p1",
        &["tell", "target_c", "--json"],
        Some("DEPENDENT_ITEM_AFTER_C"),
    );
    assert_eq!(dep_c.status.code(), Some(0));
    let dep_c_id = serde_json::from_slice::<Value>(&dep_c.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. AUTHORIZATION BOUNDARIES:
    // 1a. Ordinary agent can query/report (`patmat result`, exit 7 with full structured record),
    //     but raw IPC `resolve_delivery` as `ClientKind::Cli` and `ClientKind::Mcp` MUST be
    //     rejected (`not_authorized`).
    let ord_q = sb.run_herdr("w1:p1", &["result", &id_a, "--json"], None);
    assert_eq!(ord_q.status.code(), Some(7));
    let ord_qj: Value = serde_json::from_slice(&ord_q.stdout).unwrap();
    assert_eq!(ord_qj["error"]["code"], "delivery_unknown");
    assert_eq!(ord_qj["data"]["delivery"], "unknown");
    assert_eq!(ord_qj["data"]["target_paused_reason"], "delivery_unknown");
    for ck in [ClientKind::Cli, ClientKind::Mcp] {
        let mut raw = RawIpc::connect(&sb.socket_path, ck);
        let resp = raw.call(
            "resolve_delivery",
            json!({
                "operation_id": "op_11111111111111111111111111111111",
                "auth": { "kind": "cli_session", "session_id": "ms_fake" },
                "args": { "id": id_a, "action": "abandon" }
            }),
        );
        assert_eq!(
            resp.error.as_ref().unwrap().data.as_ref().unwrap()["code"],
            "not_authorized",
            "ordinary client {ck:?} must be denied resolve_delivery"
        );
    }

    // 1b. Legacy desktop pairing (`claude-desktop`, `legacy_basic`): tools/list has ONLY 3 tools,
    //     calling `resolve_delivery` returns `-32602`, target stays paused!
    {
        let mut legacy = sb.spawn_manage_mcp("claude-desktop");
        let _ = legacy.initialize();
        let tools: Vec<String> = legacy.tools_list(2)["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(tools, vec!["list_agents", "ask_agent", "get_result"]);
        let denied = legacy.call_tool(
            3,
            "resolve_delivery",
            json!({ "id": id_b, "action": "abandon" }),
        );
        assert_eq!(denied["error"]["code"], -32602);
        legacy.close();
    }

    // 1c. Private File-Relay MUST reject `resolve_delivery` with `not_authorized`!
    {
        let desc = relay_http::read_relay_descriptor(&sb.state_dir);
        let now = 1_797_500_000_000i64;
        let env = relay_http::build_signed_relay_envelope(
            &desc,
            relay_http::new_relay_id(),
            relay_http::new_nonce(),
            "manage_mcp",
            "resolve_delivery",
            patmat_core::identity::HostKind::Herdr,
            Some("w1:p1".into()),
            Some(sb.herdr_sock.clone()),
            now,
            now + 30_000,
            json!({
                "operation_id": "op_22222222222222222222222222222222",
                "auth": { "kind": "cli_session", "session_id": "ms_fake" },
                "args": { "id": id_a, "action": "abandon" }
            }),
        );
        let resp =
            relay_http::send_relay_envelope(&sb.state_dir, &env, false, Duration::from_secs(3));
        let code = resp.response["error"]["data"]["code"]
            .as_str()
            .unwrap_or("");
        assert!(
            matches!(code, "not_authorized" | "auth_denied"),
            "private relay MUST deny resolve_delivery, got {resp:?}"
        );

        // 1c-bis. Loopback HTTP MUST ALSO reject `resolve_delivery` even with valid bearer token!
        let runtime_dir = sb.socket_path.parent().unwrap();
        let http_addr = fs::read_to_string(runtime_dir.join("loopback.addr"))
            .unwrap()
            .trim()
            .to_string();
        let http_tok = fs::read_to_string(runtime_dir.join("loopback.token"))
            .unwrap()
            .trim()
            .to_string();
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resolve_delivery",
            "params": {
                "operation_id": "op_33333333333333333333333333333333",
                "auth": { "kind": "cli_session", "session_id": "ms_fake" },
                "args": { "id": id_a, "action": "abandon" }
            }
        })
        .to_string();
        let auth_hdr = format!("Bearer {http_tok}");
        let (status, hjson) = relay_http::http_rpc_call(
            &http_addr,
            "POST",
            "/rpc",
            Some(&http_addr),
            None,
            Some(&auth_hdr),
            Some("application/json"),
            &body,
            None,
        );
        let hcode = hjson["error"]["data"]["code"].as_str().unwrap_or("");
        assert!(
            status == 403 || matches!(hcode, "not_authorized" | "auth_denied"),
            "loopback HTTP MUST deny resolve_delivery, got status={status} body={hjson}"
        );
    }

    // 1d. CLI `--yes` / `-y` auth bypass MUST be rejected with exit 2 (`usage`).
    let yes_bypass = sb.run_manage(
        &[
            "manage",
            "resolve-delivery",
            &id_a,
            "--action",
            "abandon",
            "--yes",
        ],
        None,
    );
    assert_eq!(yes_bypass.status.code(), Some(2));

    // 1e. Ambiguous-origin Full desktop (`deepseek-desktop`) requires local confirmation:
    //     deny -> `auth_denied` with ZERO side effects; approve -> succeeds!
    {
        let mut ds = sb.spawn_manage_mcp("deepseek-desktop");
        let _ = ds.initialize();
        fs::write(
            sb.state_dir.join("test_sensitive_auth_policy.json"),
            r#"{"mode":"deny"}"#,
        )
        .unwrap();
        let denied = ds.call_tool(
            2,
            "resolve_delivery",
            json!({ "id": id_b, "action": "abandon" }),
        );
        assert_eq!(denied["result"]["isError"], true);
        assert_eq!(
            denied["result"]["structuredContent"]["error"]["code"],
            "auth_denied"
        );
        assert_eq!(
            Store::open_readonly(&sb.state_dir)
                .unwrap()
                .get_delivery_resolution(&id_b)
                .unwrap()
                .unwrap()
                .resolution_state,
            ResolutionState::Pending
        );

        // Now approve local confirmation -> Branch (b) `abandon` via Full MCP!
        fs::write(
            sb.state_dir.join("test_sensitive_auth_policy.json"),
            r#"{"mode":"approve"}"#,
        )
        .unwrap();
        let ab = ds.call_tool(
            3,
            "resolve_delivery",
            json!({ "id": id_b, "action": "abandon", "note": "skipping lost item" }),
        );
        assert_eq!(ab["result"]["isError"], false, "abandon failed: {ab}");
        let ab_data = &ab["result"]["structuredContent"]["data"];
        assert_eq!(ab_data["delivery"], "unknown");
        assert_eq!(ab_data["host_receipt_recorded"], false);
        assert_eq!(ab_data["resolution"]["resolution_state"], "human_abandoned");
        assert_eq!(ab_data["resolution"]["human_decision"], "abandon");
        assert_eq!(ab_data["resolution"]["actual_outcome"], "abandoned");
        assert_eq!(ab_data["resolution"]["decision_note"], "skipping lost item");
        assert_eq!(ab_data["target_unpaused"], true);
        ds.close();
    }
    // `target_b` MUST deliver ONLY `AFTER_B_TELL` (total count == 2: initial stalled + `AFTER_B_TELL`;
    // ZERO resend of `BODY_ABANDON_B`)!
    assert!(
        wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p3").len() == 2
        }),
        "target_b must deliver AFTER_B_TELL after abandon"
    );
    let b_delivs = sb.herdr_deliveries_for("w1:p3");
    assert_eq!(b_delivs.len(), 2);
    assert!(b_delivs[1].contains("AFTER_B_TELL"));

    // 2. Branch (a) `confirm_received` via explicit management CLI (`patmat manage resolve`):
    //    - `delivery` stays `"unknown"`, `host_receipt_recorded == false`, SQLite `deliveries.state == 'unknown'`
    //      & `receipt == false` (human choice NEVER forged as host receipt!).
    //    - `execution` stays `"unknown"`, `acceptance` stays `"unverified"`.
    //    - Original task stays tracked (late reply updates `actual_outcome == "answered"`), and
    //      `AFTER_A_TELL` delivers after unpause!
    let conf = sb.run_manage(
        &[
            "manage",
            "resolve",
            &id_a,
            "--action",
            "confirm-received",
            "--note",
            "checked pane",
            "--json",
        ],
        None,
    );
    assert!(
        conf.status.success(),
        "confirm-received failed: stdout={} stderr={}",
        String::from_utf8_lossy(&conf.stdout),
        String::from_utf8_lossy(&conf.stderr)
    );
    let conf_j: Value = serde_json::from_slice(&conf.stdout).unwrap();
    assert_eq!(conf_j["data"]["delivery"], "unknown");
    assert_eq!(conf_j["data"]["host_receipt_recorded"], false);
    assert_eq!(conf_j["data"]["execution"], "unknown");
    assert_eq!(conf_j["data"]["acceptance"], "unverified");
    assert_eq!(
        conf_j["data"]["resolution"]["resolution_state"],
        "human_confirm_received"
    );
    assert_eq!(
        conf_j["data"]["resolution"]["human_decision"],
        "confirm_received"
    );
    assert_eq!(
        conf_j["data"]["resolution"]["decision_note"],
        "checked pane"
    );
    assert_eq!(conf_j["data"]["target_unpaused"], true);
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let (d_state, _hc, ev_raw) = store.get_delivery_evidence(&id_a).unwrap().unwrap();
        assert_eq!(d_state, "unknown");
        let ev: Value = serde_json::from_str(ev_raw.as_deref().unwrap()).unwrap();
        assert_eq!(ev["receipt"], false);
    }
    assert!(
        wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p2").len() == 2
        }),
        "AFTER_A_TELL must deliver after confirm_received unpauses target_a"
    );
    assert!(sb.herdr_deliveries_for("w1:p2")[1].contains("AFTER_A_TELL"));

    // Original target replies to `id_a` later -> tracked cleanly!
    let rep_a = sb.run_herdr("w1:p2", &["reply", &id_a, "--json"], Some("LATE_ANSWER_A"));
    assert!(rep_a.status.success());
    let mg_res_a = sb.run_manage(&["manage", "result", &id_a, "--json"], None);
    assert!(mg_res_a.status.success());
    let mg_res_aj: Value = serde_json::from_slice(&mg_res_a.stdout).unwrap();
    assert_eq!(mg_res_aj["data"]["delivery"], "unknown");
    assert_eq!(mg_res_aj["data"]["answer"], "answered");
    assert_eq!(mg_res_aj["data"]["acceptance"], "unverified");
    assert_eq!(mg_res_aj["data"]["reply"]["body"], "LATE_ANSWER_A");
    assert_eq!(
        mg_res_aj["data"]["delivery_resolution"]["actual_outcome"],
        "answered"
    );

    // 3. Branch (c) `redispatch`:
    //    - Refused unless BOTH `confirm_not_received=true` AND `user_confirmed=true`!
    //    - With both, allocates linked NEW ID (`new_id != id_c`, `retry_of_id == id_c`), preserves
    //      original unknown record, and delivers STRICTLY BEFORE dependent `dep_c` (`[new_id, dep_c]`)!
    // Upgrade `claude-desktop` to `full` so we test clean Full MCP too!
    let upg = sb.run_manage(&["manage", "upgrade", "claude-desktop", "--json"], None);
    assert!(upg.status.success());
    let mut claude_mcp = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude_mcp.initialize();

    for (not_recv, user_conf) in [(false, false), (true, false), (false, true)] {
        let bad = claude_mcp.call_tool(
            10,
            "resolve_delivery",
            json!({
                "id": id_c,
                "action": "redispatch",
                "confirm_not_received": not_recv,
                "user_confirmed": user_conf
            }),
        );
        assert_eq!(
            bad["result"]["isError"], true,
            "redispatch must refuse ({not_recv}, {user_conf}): {bad}"
        );
        assert_eq!(
            bad["result"]["structuredContent"]["error"]["code"],
            "invalid_argument"
        );
    }
    assert_eq!(sb.herdr_deliveries_for("w1:p4").len(), 1);

    let red = claude_mcp.call_tool(
        11,
        "resolve_delivery",
        json!({
            "id": id_c,
            "action": "redispatch",
            "confirm_not_received": true,
            "user_confirmed": true,
            "note": "verified absent on screen"
        }),
    );
    assert_eq!(red["result"]["isError"], false, "redispatch failed: {red}");
    let red_data = &red["result"]["structuredContent"]["data"];
    assert_eq!(red_data["delivery"], "unknown");
    assert_eq!(red_data["host_receipt_recorded"], false);
    assert_eq!(
        red_data["resolution"]["resolution_state"],
        "human_redispatched"
    );
    assert_eq!(red_data["resolution"]["user_confirmed"], true);
    assert_eq!(red_data["resolution"]["not_received_verified"], true);
    let new_id_c = red_data["resolution"]["redispatched_id"]
        .as_str()
        .expect("linked redispatched_id must be present")
        .to_string();
    assert_ne!(new_id_c, id_c);
    claude_mcp.close();

    // Wait for BOTH `new_id_c` and `dep_c` to deliver on `target_c` (`w1:p4`):
    // Total deliveries on `w1:p4` == 3:
    //   [0] original stalled `id_c`
    //   [1] linked redispatch `new_id_c` (MUST arrive STRICTLY BEFORE `dep_c`!)
    //   [2] dependent `dep_c` (`DEPENDENT_ITEM_AFTER_C`)
    assert!(
        wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p4").len() == 3
        }),
        "expected [orig_stalled, new_id_c, dep_c] on target_c, got {:?}",
        sb.herdr_deliveries_for("w1:p4")
    );
    let c_delivs = sb.herdr_deliveries_for("w1:p4");
    assert_eq!(c_delivs.len(), 3);
    assert!(
        c_delivs[1].contains(&new_id_c) && c_delivs[1].contains("BODY_REDISPATCH_C"),
        "delivery[1] must be linked redispatch {new_id_c} ahead of dependent item: {}",
        c_delivs[1]
    );
    assert!(
        !c_delivs[1].contains(&id_c),
        "redispatched envelope must carry new_id {new_id_c}, not old {id_c}: {}",
        c_delivs[1]
    );
    assert!(
        c_delivs[2].contains("DEPENDENT_ITEM_AFTER_C") && c_delivs[2].contains(&dep_c_id),
        "delivery[2] must be dependent item {dep_c_id} strictly AFTER redispatch: {}",
        c_delivs[2]
    );

    // Original unknown record preserved; linked new record has `retry_of_id == id_c`!
    let new_rec_out = sb.run_manage(&["manage", "result", &new_id_c, "--json"], None);
    assert!(new_rec_out.status.success());
    let new_rec_j: Value = serde_json::from_slice(&new_rec_out.stdout).unwrap();
    assert_eq!(new_rec_j["data"]["retry_of_id"], id_c);
    assert_eq!(new_rec_j["data"]["delivery"], "delivered");
    let orig_rec_out = sb.run_manage(&["manage", "result", &id_c, "--json"], None);
    assert!(orig_rec_out.status.success());
    let orig_rec_j: Value = serde_json::from_slice(&orig_rec_out.stdout).unwrap();
    assert_eq!(orig_rec_j["data"]["delivery"], "unknown");
    assert_eq!(
        orig_rec_j["data"]["delivery_resolution"]["redispatched_id"],
        new_id_c
    );
    assert_eq!(
        orig_rec_j["data"]["delivery_resolution"]["actual_outcome"],
        "redispatch_delivered"
    );

    // 4. Verify CLI `--operation <op_id>` selector works identically on `target_d`!
    let by_op = sb.run_manage(
        &[
            "manage",
            "resolve-delivery",
            "--operation",
            &op_d,
            "--action",
            "redispatch",
            "--confirm-not-received",
            "--confirm-redispatch",
            "--json",
        ],
        None,
    );
    assert!(
        by_op.status.success(),
        "resolve-delivery --operation failed: {}",
        String::from_utf8_lossy(&by_op.stderr)
    );
    let by_op_j: Value = serde_json::from_slice(&by_op.stdout).unwrap();
    assert_eq!(by_op_j["data"]["id"], id_d);
    assert!(by_op_j["data"]["resolution"]["redispatched_id"].is_string());
    assert!(wait_until(Duration::from_secs(6), || {
        sb.herdr_deliveries_for("w1:p5").len() == 2
    }));
}

// ---------------------------------------------------------------------------
// AC4: Concurrency, late-evidence races (both orders), restart after decision,
//      and post-recovery identity/turn/input-protection enforcement
// ---------------------------------------------------------------------------

#[test]
fn issue42_ac4_concurrency_late_evidence_restart_and_post_recovery_safety() {
    let sb = RecoverySandbox::new();
    sb.seed_herdr_agents(json!([
        make_herdr_agent(
            "w1:p1",
            "alice",
            "claude",
            "idle",
            "sess-alice",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p2",
            "conc_t",
            "claude",
            "idle",
            "sess-conc",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p3",
            "race1_t",
            "claude",
            "idle",
            "sess-race1",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p4",
            "race2_t",
            "claude",
            "idle",
            "sess-race2",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p5",
            "restart_t",
            "claude",
            "idle",
            "sess-restart",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p6",
            "prot_t",
            "claude",
            "idle",
            "sess-prot",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p7",
            "inc_t",
            "claude",
            "idle",
            "sess-inc-v1",
            &sb.project_dir
        )
    ]));
    sb.pair_claude_and_deepseek("full", "full");

    // Trigger `delivery_unknown` on all 6 target peers (`w1:p2`..`w1:p7`).
    for pane in ["w1:p2", "w1:p3", "w1:p4", "w1:p5", "w1:p6", "w1:p7"] {
        fs::write(
            sb.mock_state.join(format!("prompt_mode_{pane}")),
            "stalled_advance",
        )
        .unwrap();
    }
    let mk_unknown = |name: &str, body: &str| -> String {
        let out = sb.run_herdr("w1:p1", &["ask", name, "--json"], Some(body));
        assert_eq!(out.status.code(), Some(7));
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["error"]["request_id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let conc_id = mk_unknown("conc_t", "CONC_BODY");
    let race1_id = mk_unknown("race1_t", "RACE1_BODY");
    let race2_id = mk_unknown("race2_t", "RACE2_BODY");
    let restart_id = mk_unknown("restart_t", "RESTART_BODY");
    let prot_id = mk_unknown("prot_t", "PROT_BODY");
    let inc_id = mk_unknown("inc_t", "INC_BODY");
    for pane in ["w1:p2", "w1:p3", "w1:p4", "w1:p5", "w1:p6", "w1:p7"] {
        fs::remove_file(sb.mock_state.join(format!("prompt_mode_{pane}"))).unwrap();
    }

    // 1. TWO MANAGEMENT ENTRIES DECIDING CONCURRENTLY (`Barrier(2)`):
    //    CLI `patmat manage resolve-delivery` vs Full MCP `resolve_delivery` both request
    //    `redispatch` on `conc_id` -> STRICTLY ONE wins, other gets `operation_conflict`,
    //    host receive count on `w1:p2` == 2 (1 initial stalled + 1 redispatch = ZERO duplicates!).
    {
        let barrier = Arc::new(Barrier::new(2));
        let b_cli = Arc::clone(&barrier);
        let conc_cli = conc_id.clone();
        let bin = sb.patmat_bin();
        let path_env = sb.path_env();
        let home = sb.home_dir.clone();
        let codex_home = sb.codex_home.clone();
        let config_dir = sb.config_dir.clone();
        let mock_state = sb.mock_state.clone();
        let state_dir = sb.state_dir.clone();
        let sock = sb.socket_path.clone();

        let t_cli = thread::spawn(move || {
            let mut c = Command::new(bin);
            c.args([
                "manage",
                "resolve-delivery",
                &conc_cli,
                "--action",
                "redispatch",
                "--confirm-not-received",
                "--confirm-redispatch",
                "--json",
            ]);
            c.env_clear();
            c.env("PATH", path_env);
            c.env("HOME", home);
            c.env("CODEX_HOME", codex_home);
            c.env("MOCK_STATE", mock_state);
            c.env("PATMAT_TEST_MODE", "1");
            c.env("PATMAT_STATE_DIR", state_dir);
            c.env("PATMAT_CONFIG_DIR", config_dir);
            c.env("PATMAT_SOCKET", sock);
            c.stdin(Stdio::null());
            b_cli.wait();
            c.output().unwrap()
        });

        let mut mcp = sb.spawn_manage_mcp("claude-desktop");
        let _ = mcp.initialize();
        let conc_mcp = conc_id.clone();
        let b_mcp = Arc::clone(&barrier);
        let t_mcp = thread::spawn(move || {
            b_mcp.wait();
            let res = mcp.call_tool(
                2,
                "resolve_delivery",
                json!({
                    "id": conc_mcp,
                    "action": "redispatch",
                    "confirm_not_received": true,
                    "user_confirmed": true
                }),
            );
            mcp.close();
            res
        });

        let cli_out = t_cli.join().unwrap();
        let mcp_res = t_mcp.join().unwrap();
        let cli_ok = cli_out.status.success();
        let mcp_ok = mcp_res["result"]["isError"] == false;
        assert!(
            cli_ok ^ mcp_ok,
            "EXACTLY ONE concurrent management decision must succeed: cli_ok={cli_ok} ({}) mcp_ok={mcp_ok} ({mcp_res})",
            String::from_utf8_lossy(&cli_out.stdout)
        );
        if !cli_ok {
            let j: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
            assert_eq!(j["error"]["code"], "operation_conflict");
        } else {
            assert_eq!(
                mcp_res["result"]["structuredContent"]["error"]["code"],
                "operation_conflict"
            );
        }

        assert!(wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p2").len() == 2
        }));
        thread::sleep(Duration::from_millis(250));
        assert_eq!(
            sb.herdr_deliveries_for("w1:p2").len(),
            2,
            "ZERO duplicate host deliveries allowed across concurrent resolve_delivery calls"
        );
    }

    // 2. DECISION RACING WITH LATE EVIDENCE — ORDERING 1:
    //    `resolve_delivery(redispatch)` runs live auto-verify (`inconclusive`), pauses at
    //    `test_pause_resolve.flag` BEFORE SQLite commit -> late `reply` from `race1_t` commits ->
    //    release resolve -> `resolve_delivery` MUST refuse with `operation_conflict` and trigger
    //    ZERO duplicate host deliveries!
    {
        fs::write(sb.state_dir.join("test_pause_resolve.flag"), "1").unwrap();
        let _ = fs::remove_file(sb.state_dir.join("test_paused_resolve.marker"));
        let _ = fs::remove_file(sb.state_dir.join("test_pause_resolve.release"));

        let mut mcp = sb.spawn_manage_mcp("claude-desktop");
        let _ = mcp.initialize();
        let r1_id = race1_id.clone();
        let t_resolve = thread::spawn(move || {
            let res = mcp.call_tool(
                2,
                "resolve_delivery",
                json!({
                    "id": r1_id,
                    "action": "redispatch",
                    "confirm_not_received": true,
                    "user_confirmed": true
                }),
            );
            mcp.close();
            res
        });

        assert!(
            wait_until(Duration::from_secs(5), || {
                sb.state_dir.join("test_paused_resolve.marker").exists()
            }),
            "resolve_delivery must hit pause hook before SQLite commit"
        );

        let late_rep = sb.run_herdr(
            "w1:p3",
            &["reply", &race1_id, "--json"],
            Some("LATE_REPLY_1"),
        );
        assert!(late_rep.status.success());
        fs::write(sb.state_dir.join("test_pause_resolve.release"), "1").unwrap();

        let r_res = t_resolve.join().unwrap();
        assert_eq!(r_res["result"]["isError"], true);
        assert_eq!(
            r_res["result"]["structuredContent"]["error"]["code"],
            "operation_conflict"
        );
        thread::sleep(Duration::from_millis(200));
        assert_eq!(
            sb.herdr_deliveries_for("w1:p3").len(),
            1,
            "Ordering 1 race must produce ZERO duplicate deliveries"
        );
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let res = store.get_delivery_resolution(&race1_id).unwrap().unwrap();
        assert_eq!(res.resolution_state, ResolutionState::AutoConfirmedReceived);
        assert_eq!(res.resolution_source, Some(ResolutionSource::LateEvidence));
        assert!(res.redispatched_message_id.is_none());
    }

    // 3. DECISION RACING WITH LATE EVIDENCE — ORDERING 2:
    //    `race2_t` is `working`, `resolve_delivery(redispatch)` commits & queues `new_race2_id`,
    //    THEN late `reply` on original `race2_id` arrives BEFORE `new_race2_id` claims send ->
    //    `new_race2_id` is atomically cancelled (`superseded_by_late_evidence`) and receives ZERO
    //    host deliveries even after `race2_t` returns `idle`!
    {
        sb.set_herdr_status("w1:p4", "working");
        let red2 = sb.run_manage(
            &[
                "manage",
                "resolve-delivery",
                &race2_id,
                "--action",
                "redispatch",
                "--confirm-not-received",
                "--confirm-redispatch",
                "--json",
            ],
            None,
        );
        assert!(red2.status.success());
        let red2_j: Value = serde_json::from_slice(&red2.stdout).unwrap();
        let new_race2_id = red2_j["data"]["resolution"]["redispatched_id"]
            .as_str()
            .unwrap()
            .to_string();

        let late_rep2 = sb.run_herdr(
            "w1:p4",
            &["reply", &race2_id, "--json"],
            Some("LATE_REPLY_CANCELS_RETRY"),
        );
        assert!(late_rep2.status.success());

        sb.set_herdr_status("w1:p4", "idle");
        thread::sleep(Duration::from_millis(250));
        assert_eq!(
            sb.herdr_deliveries_for("w1:p4").len(),
            1,
            "Ordering 2 late reply must supersede queued retry with ZERO duplicate host delivery"
        );
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let retry_q = store.get_queue_item(&new_race2_id).unwrap().unwrap();
        assert_eq!(retry_q.state, QueueItemState::Cancelled);
        assert_eq!(
            retry_q.last_error_code.as_deref(),
            Some("superseded_by_late_evidence")
        );
    }

    // 4. RESTART AFTER DECISION (both while retry is `queued` AND after retry is `delivered`):
    //    ZERO duplicate host deliveries, and resolved unknowns NEVER re-pause!
    {
        sb.set_herdr_status("w1:p5", "working");
        let red_r = sb.run_manage(
            &[
                "manage",
                "resolve-delivery",
                &restart_id,
                "--action",
                "redispatch",
                "--confirm-not-received",
                "--confirm-redispatch",
                "--json",
            ],
            None,
        );
        assert!(red_r.status.success());
        let new_restart_id = serde_json::from_slice::<Value>(&red_r.stdout).unwrap()["data"]
            ["resolution"]["redispatched_id"]
            .as_str()
            .unwrap()
            .to_string();

        // SIGKILL & restart while retry is still `queued` -> delivers ONCE when `restart_t` turns idle!
        sb.kill_daemon_sigkill();
        sb.wake_daemon();
        assert_eq!(sb.herdr_deliveries_for("w1:p5").len(), 1);
        sb.set_herdr_status("w1:p5", "idle");
        assert!(wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p5").len() == 2
                && Store::open_readonly(&sb.state_dir)
                    .ok()
                    .and_then(|s| s.get_queue_item(&new_restart_id).ok().flatten())
                    .is_some_and(|q| q.state == QueueItemState::Delivered)
        }));

        // SIGKILL & restart AGAIN after retry delivered -> ZERO duplicate delivery, target stays unpaused!
        sb.kill_daemon_sigkill();
        sb.wake_daemon();
        thread::sleep(Duration::from_millis(250));
        assert_eq!(sb.herdr_deliveries_for("w1:p5").len(), 2);
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let orig_q = store.get_queue_item(&restart_id).unwrap().unwrap();
        assert!(
            store
                .get_target_queue_state(&orig_q.target_instance_id)
                .unwrap()
                .and_then(|t| t.paused_reason)
                .is_none(),
            "resolved unknown MUST NOT re-pause target after restart"
        );
    }

    // 5. POST-RECOVERY INPUT PROTECTION (`herdr` non-empty draft):
    //    Resolve `prot_id` via `redispatch` while `prot_t` has a user draft -> MUST defer with
    //    `input_nonempty` (ZERO delivery!), then deliver cleanly once screen returns empty!
    {
        fs::write(
            sb.mock_state.join("screen_w1:p6"),
            "\x1b[1m›\x1b[0m user is typing an unsent draft\n  ? for shortcuts\n",
        )
        .unwrap();
        let red_p = sb.run_manage(
            &[
                "manage",
                "resolve-delivery",
                &prot_id,
                "--action",
                "redispatch",
                "--confirm-not-received",
                "--confirm-redispatch",
                "--json",
            ],
            None,
        );
        assert!(red_p.status.success());
        let new_prot_id = serde_json::from_slice::<Value>(&red_p.stdout).unwrap()["data"]
            ["resolution"]["redispatched_id"]
            .as_str()
            .unwrap()
            .to_string();

        assert!(
            wait_until(Duration::from_secs(4), || {
                Store::open_readonly(&sb.state_dir)
                    .ok()
                    .and_then(|s| s.get_queue_item(&new_prot_id).ok().flatten())
                    .is_some_and(|q| {
                        q.state == QueueItemState::Queued
                            && q.defer_reason == Some(DeliveryDeferReason::InputNotEmpty)
                    })
            }),
            "post-recovery redispatch MUST still enforce herdr draft input protection"
        );
        assert_eq!(sb.herdr_deliveries_for("w1:p6").len(), 1);

        // Clear draft -> delivers cleanly!
        fs::remove_file(sb.mock_state.join("screen_w1:p6")).unwrap();
        assert!(wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p6").len() == 2
        }));
    }

    // 6. POST-RECOVERY INCARNATION IDENTITY CHECK:
    //    Resolve `inc_id` via `redispatch` while `inc_t` is `working`, then swap `inc_t` to a
    //    same-name replacement (`sess-inc-v2`) -> linked retry ends `ended_target_gone` with ZERO
    //    delivery to the same-name replacement!
    {
        sb.set_herdr_status("w1:p7", "working");
        let red_i = sb.run_manage(
            &[
                "manage",
                "resolve-delivery",
                &inc_id,
                "--action",
                "redispatch",
                "--confirm-not-received",
                "--confirm-redispatch",
                "--json",
            ],
            None,
        );
        assert!(red_i.status.success());
        let new_inc_id = serde_json::from_slice::<Value>(&red_i.stdout).unwrap()["data"]
            ["resolution"]["redispatched_id"]
            .as_str()
            .unwrap()
            .to_string();

        let path = sb.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"].as_str() == Some("w1:p7") {
                a["agent_status"] = json!("idle");
                a["agent_session"]["value"] = json!("sess-inc-v2");
            }
        }
        atomic_write(
            &path,
            serde_json::to_string_pretty(&doc).unwrap().as_bytes(),
        );

        assert!(
            wait_until(Duration::from_secs(6), || {
                Store::open_readonly(&sb.state_dir)
                    .ok()
                    .and_then(|s| s.get_queue_item(&new_inc_id).ok().flatten())
                    .is_some_and(|q| q.state == QueueItemState::EndedTargetGone)
            }),
            "post-recovery redispatch MUST reject same-name reopened incarnation"
        );
        thread::sleep(Duration::from_millis(200));
        assert_eq!(sb.herdr_deliveries_for("w1:p7").len(), 1);
    }

    // 7. POST-RECOVERY SUB-AGENT SINGLE OPEN TURN OCCUPANCY + HUMAN CONFIRMATION != EXECUTION/ACCEPTANCE:
    //    Spawn sub-agent `sub_r` under `alice` (no prompt), send Turn 1 `ask sub_r` triggering
    //    `delivery_unknown`, then resolve via `confirm_received` ->
    //    - `execution` stays `"unknown"`, `acceptance` stays `"unverified"`, `host_receipt_recorded == false`
    //    - Turn 1 STILL occupies `sub_r`, so parent's Turn 2 `ask sub_r` is STILL blocked with
    //      `child_working` (exit 11)!
    //    - Only after `sub_r` actually replies to Turn 1 does Turn 2 succeed!
    {
        let sp = sb.run_herdr(
            "w1:p1",
            &[
                "spawn",
                "claude",
                "--no-prompt",
                "--full-name",
                "sub_r",
                "--json",
            ],
            None,
        );
        assert!(
            sp.status.success(),
            "spawn sub_r failed: {}",
            String::from_utf8_lossy(&sp.stderr)
        );
        let sp_j: Value = serde_json::from_slice(&sp.stdout).unwrap();
        let child_pane = sp_j["data"]["pane_id"].as_str().unwrap().to_string();

        fs::write(
            sb.mock_state.join(format!("prompt_mode_{child_pane}")),
            "stalled_advance",
        )
        .unwrap();
        let t1 = sb.run_herdr("w1:p1", &["ask", "sub_r", "--json"], Some("SUB_TURN_1"));
        assert_eq!(t1.status.code(), Some(7));
        let t1_id = serde_json::from_slice::<Value>(&t1.stdout).unwrap()["error"]["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        fs::remove_file(sb.mock_state.join(format!("prompt_mode_{child_pane}"))).unwrap();

        let conf_t1 = sb.run_manage(
            &[
                "manage",
                "resolve-delivery",
                &t1_id,
                "--action",
                "confirm-received",
                "--json",
            ],
            None,
        );
        assert!(conf_t1.status.success());
        let conf_t1_j: Value = serde_json::from_slice(&conf_t1.stdout).unwrap();
        assert_eq!(conf_t1_j["data"]["delivery"], "unknown");
        assert_eq!(conf_t1_j["data"]["host_receipt_recorded"], false);
        assert_eq!(conf_t1_j["data"]["execution"], "unknown");
        assert_eq!(conf_t1_j["data"]["acceptance"], "unverified");
        assert_eq!(conf_t1_j["data"]["target_unpaused"], true);

        // Turn 1 is STILL open -> Turn 2 MUST be blocked (`child_working`, exit 11)!
        let t2_blocked = sb.run_herdr(
            "w1:p1",
            &["ask", "sub_r", "--json"],
            Some("SUB_TURN_2_EARLY"),
        );
        assert_eq!(t2_blocked.status.code(), Some(11));
        let t2_bj: Value = serde_json::from_slice(&t2_blocked.stdout).unwrap();
        assert_eq!(t2_bj["error"]["code"], "child_working");

        // Sub-agent replies to Turn 1 -> closes Turn 1 cleanly -> Turn 2 succeeds!
        let rep_t1 = sb.run_herdr(
            &child_pane,
            &["reply", &t1_id, "--json"],
            Some("SUB_T1_DONE"),
        );
        assert!(rep_t1.status.success());
        let t2_ok = sb.run_herdr("w1:p1", &["ask", "sub_r", "--json"], Some("SUB_TURN_2_OK"));
        assert_eq!(t2_ok.status.code(), Some(0));
        let t2_j: Value = serde_json::from_slice(&t2_ok.stdout).unwrap();
        assert_eq!(t2_j["data"]["turn"], 2);
        assert_eq!(t2_j["data"]["delivery"], "delivered");
    }
}

#[test]
fn fix11_redispatch_binds_current_operator_authority_across_revoke_repair_and_cli() {
    let sb = RecoverySandbox::new();
    sb.seed_herdr_agents(json!([
        make_herdr_agent(
            "w1:p1",
            "alice",
            "claude",
            "idle",
            "sess-alice",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p2",
            "target_a",
            "claude",
            "idle",
            "sess-a",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p3",
            "target_b",
            "claude",
            "idle",
            "sess-b",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p4",
            "target_c",
            "claude",
            "idle",
            "sess-c",
            &sb.project_dir
        ),
        make_herdr_agent(
            "w1:p5",
            "target_d",
            "claude",
            "idle",
            "sess-d",
            &sb.project_dir
        )
    ]));
    // Pair BOTH desktop clients with `full` scope (`claude-desktop` = A, `deepseek-desktop` = B).
    sb.pair_claude_and_deepseek("full", "full");
    let claude_ident = patmat::desktop::profile_for_client("claude-desktop")
        .unwrap()
        .expected_identity();
    let claude_app = sb.create_mock_app(
        "Claude",
        claude_ident.bundle_id,
        claude_ident.team_id,
        claude_ident.signing_policy,
    );

    // Trigger 4 management-origin `delivery_unknown` items from Client A (`claude-desktop`).
    for pane in ["w1:p2", "w1:p3", "w1:p4", "w1:p5"] {
        fs::write(
            sb.mock_state.join(format!("prompt_mode_{pane}")),
            "stalled_advance",
        )
        .unwrap();
    }
    let mut mcp_a1 = sb.spawn_manage_mcp("claude-desktop");
    let _ = mcp_a1.initialize();
    let send_unk = |mcp: &mut McpHandle, id: u64, to: &str, body: &str| -> String {
        let resp = mcp.call_tool(id, "send_message", json!({ "to": to, "body": body }));
        assert_eq!(
            resp["result"]["isError"], true,
            "expected delivery_unknown, got {resp}"
        );
        assert_eq!(
            resp["result"]["structuredContent"]["error"]["code"],
            "delivery_unknown"
        );
        resp["result"]["structuredContent"]["error"]["request_id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let id_a = send_unk(&mut mcp_a1, 10, "herdr/main/target_a@w1:p2", "FIX11_BODY_A");
    let id_b = send_unk(&mut mcp_a1, 11, "herdr/main/target_b@w1:p3", "FIX11_BODY_B");
    let id_c = send_unk(&mut mcp_a1, 12, "herdr/main/target_c@w1:p4", "FIX11_BODY_C");
    let id_d = send_unk(&mut mcp_a1, 13, "herdr/main/target_d@w1:p5", "FIX11_BODY_D");
    mcp_a1.close();
    for pane in ["w1:p2", "w1:p3", "w1:p4", "w1:p5"] {
        fs::remove_file(sb.mock_state.join(format!("prompt_mode_{pane}"))).unwrap();
    }

    // Revoke Client A (`claude-desktop`)!
    let rev_a1 = sb.run_manage(&["manage", "revoke", "claude-desktop", "--json"], None);
    assert!(rev_a1.status.success(), "revoke A failed: {:?}", rev_a1);

    // -------------------------------------------------------------------------
    // Case 1: A revoked -> B (`deepseek-desktop`) redispatches `id_a` ->
    //         bound to B's active auth_scope (NOT A's revoked scope!), delivers cleanly!
    // -------------------------------------------------------------------------
    let mut mcp_b = sb.spawn_manage_mcp("deepseek-desktop");
    let _ = mcp_b.initialize();
    let delivs_a_before = sb.herdr_deliveries_for("w1:p2").len();
    let res_a = mcp_b.call_tool(
        20,
        "resolve_delivery",
        json!({
            "id": id_a,
            "action": "redispatch",
            "confirm_not_received": true,
            "user_confirmed": true
        }),
    );
    assert_ne!(
        res_a["result"]["isError"], true,
        "B redispatch of id_a failed: {res_a}"
    );
    let retry_a_id = res_a["result"]["structuredContent"]["data"]["resolution"]["redispatched_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p2").len() == delivs_a_before + 1
                && Store::open_readonly(&sb.state_dir)
                    .ok()
                    .and_then(|s| s.get_queue_item(&retry_a_id).ok().flatten())
                    .is_some_and(|q| q.state == QueueItemState::Delivered)
        }),
        "B's redispatch MUST deliver (not be auto-cancelled by A's revocation)!"
    );
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let q = store.get_queue_item(&retry_a_id).unwrap().unwrap();
        assert_eq!(q.state, QueueItemState::Delivered);
        assert!(
            q.auth_scope
                .starts_with("management_client:deepseek-desktop:"),
            "expected B auth_scope, got {}",
            q.auth_scope
        );
        assert_eq!(q.from_id, "mgr:claude-desktop");
        assert_eq!(q.retry_of_message_id.as_deref(), Some(id_a.as_str()));
        let ask = store.get_ask_record(&retry_a_id).unwrap().unwrap();
        assert_eq!(ask.from_id, "mgr:claude-desktop");
    }

    // -------------------------------------------------------------------------
    // Case 2: B redispatches `id_b` while `target_b` has unsent draft -> B is REVOKED
    //         before claim -> B's queued redispatch IS cancelled by B's revocation (0 sends)!
    // -------------------------------------------------------------------------
    fs::write(
        sb.mock_state.join("screen_w1:p3"),
        "› user draft blocking send\n",
    )
    .unwrap();
    let delivs_b_before = sb.herdr_deliveries_for("w1:p3").len();
    let res_b = mcp_b.call_tool(
        21,
        "resolve_delivery",
        json!({
            "id": id_b,
            "action": "redispatch",
            "confirm_not_received": true,
            "user_confirmed": true
        }),
    );
    assert_ne!(
        res_b["result"]["isError"], true,
        "B redispatch of id_b failed: {res_b}"
    );
    let retry_b_id = res_b["result"]["structuredContent"]["data"]["resolution"]["redispatched_id"]
        .as_str()
        .unwrap()
        .to_string();
    mcp_b.close();

    // Wait briefly so worker observes draft and keeps `retry_b_id` queued, then revoke B!
    thread::sleep(Duration::from_millis(150));
    let rev_b = sb.run_manage(&["manage", "revoke", "deepseek-desktop", "--json"], None);
    assert!(rev_b.status.success(), "revoke B failed: {:?}", rev_b);
    let rev_b_j: Value = serde_json::from_slice(&rev_b.stdout).unwrap();
    assert_eq!(rev_b_j["data"]["cancelled_task_ids"], json!([retry_b_id]));

    // Clear draft -> verify ZERO deliveries to `target_b`!
    fs::remove_file(sb.mock_state.join("screen_w1:p3")).unwrap();
    thread::sleep(Duration::from_millis(300));
    assert_eq!(
        sb.herdr_deliveries_for("w1:p3").len(),
        delivs_b_before,
        "B's revoked redispatch MUST NOT deliver after draft clears"
    );
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert_eq!(
            store.get_queue_item(&retry_b_id).unwrap().unwrap().state,
            QueueItemState::Cancelled
        );
    }

    // -------------------------------------------------------------------------
    // Case 3: A re-pairs with a NEW generation -> A redispatches `id_c` ->
    //         bound to A's NEW `paired_at` generation, delivers cleanly!
    // -------------------------------------------------------------------------
    let pair_a2 = sb.run_manage(
        &[
            "manage",
            "pair",
            "claude-desktop",
            "--app",
            claude_app.to_str().unwrap(),
            "--scope",
            "full",
            "--json",
        ],
        None,
    );
    assert!(pair_a2.status.success(), "re-pair A failed: {:?}", pair_a2);
    let new_paired_at =
        serde_json::from_slice::<Value>(&pair_a2.stdout).unwrap()["data"]["paired_at"]
            .as_i64()
            .unwrap();
    let expected_a2_scope = format!("management_client:claude-desktop:{new_paired_at}");

    let mut mcp_a2 = sb.spawn_manage_mcp("claude-desktop");
    let _ = mcp_a2.initialize();
    let delivs_c_before = sb.herdr_deliveries_for("w1:p4").len();
    let res_c = mcp_a2.call_tool(
        30,
        "resolve_delivery",
        json!({
            "id": id_c,
            "action": "redispatch",
            "confirm_not_received": true,
            "user_confirmed": true
        }),
    );
    assert_ne!(
        res_c["result"]["isError"], true,
        "A2 new-gen redispatch failed: {res_c}"
    );
    let retry_c_id = res_c["result"]["structuredContent"]["data"]["resolution"]["redispatched_id"]
        .as_str()
        .unwrap()
        .to_string();
    mcp_a2.close();
    assert!(
        wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p4").len() == delivs_c_before + 1
                && Store::open_readonly(&sb.state_dir)
                    .ok()
                    .and_then(|s| s.get_queue_item(&retry_c_id).ok().flatten())
                    .is_some_and(|q| q.state == QueueItemState::Delivered)
        }),
        "A's re-paired new-generation redispatch MUST deliver!"
    );
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let q = store.get_queue_item(&retry_c_id).unwrap().unwrap();
        assert_eq!(q.state, QueueItemState::Delivered);
        assert_eq!(q.auth_scope, expected_a2_scope);
    }

    // -------------------------------------------------------------------------
    // Case 4: A revoked again -> CLI redispatches `id_d` ->
    //         bound to `management_cli:<principal>`, delivers cleanly!
    // -------------------------------------------------------------------------
    let rev_a2 = sb.run_manage(&["manage", "revoke", "claude-desktop", "--json"], None);
    assert!(rev_a2.status.success(), "revoke A2 failed: {:?}", rev_a2);
    let delivs_d_before = sb.herdr_deliveries_for("w1:p5").len();
    let res_d = sb.run_manage(
        &[
            "manage",
            "resolve-delivery",
            &id_d,
            "--action",
            "redispatch",
            "--confirm-not-received",
            "--confirm-redispatch",
            "--json",
        ],
        None,
    );
    assert!(
        res_d.status.success(),
        "CLI redispatch failed: stdout={} stderr={}",
        String::from_utf8_lossy(&res_d.stdout),
        String::from_utf8_lossy(&res_d.stderr)
    );
    let retry_d_id = serde_json::from_slice::<Value>(&res_d.stdout).unwrap()["data"]["resolution"]
        ["redispatched_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        wait_until(Duration::from_secs(6), || {
            sb.herdr_deliveries_for("w1:p5").len() == delivs_d_before + 1
                && Store::open_readonly(&sb.state_dir)
                    .ok()
                    .and_then(|s| s.get_queue_item(&retry_d_id).ok().flatten())
                    .is_some_and(|q| q.state == QueueItemState::Delivered)
        }),
        "CLI redispatch MUST deliver despite original desktop client revoked!"
    );
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let q = store.get_queue_item(&retry_d_id).unwrap().unwrap();
        assert_eq!(q.state, QueueItemState::Delivered);
        assert!(
            q.auth_scope.starts_with("management_cli:"),
            "expected management_cli auth_scope, got {}",
            q.auth_scope
        );
        assert_eq!(q.from_id, "mgr:claude-desktop");
    }
}
