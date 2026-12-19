//! End-to-end Rust daemon, CLI, and MCP integration tests for Phase 3 Issue #43
//! (`[40] 共用子回合、任务历史与 Codex 自动结果`; ADR 0005, ADR 0006, ADR 0007, ADR 0008).
//!
//! Covers all #43 acceptance criteria without paid live LLM calls (using sanitized real-schema
//! Codex CLI rollout JSONL fixtures in isolated `$CODEX_HOME/sessions`):
//! 1. Shared single-subagent turn lifecycle between parent and full management (queueing behind
//!    active parent turns, monotonic turn numbering, parent observability without auto-receiving
//!    management bodies or interfering via `steer`/`stop`/`answer`/`dismiss --force`, ordinary
//!    peer & nested sub-agent isolation preserved).
//! 2. Full management surface (`send_message`, `ask_agent`, `get_result`, `list_tasks`) across
//!    both full desktop MCP and explicit management CLI, legacy_basic 3-tool & sub-agent
//!    isolation, and ambiguous-provenance local user confirmation.
//! 3. Explicit-reply (`ask` / `ask_agent`) vs Codex CLI automatic final-output matching
//!    (`send_message`, `spawn --prompt`, `ask <child>`): session_id + input_marker + turn +
//!    baseline offset, adjacent-session & stale-text exclusion, commentary/tool noise filtering,
//!    duplicate carry-over `no_output`, clarification, interrupted, failed, truncated trailing
//!    write, unmatchable -> explicit reply preserved, idle never treated as answer/acceptance.
//! 4. Late-arrival reconciliation in BOTH arrival orders (auto->explicit dedup & correction with
//!    discrepancy trace + initiator notification; explicit->auto discrepancy preservation without
//!    overwriting explicit reply, reopening turn, or corrupting Turn N+1).
//! 5. Original-initiator success-notification suppression (peer & parent-child active wait/pull,
//!    restart persistence, bystander & `list_tasks` non-suppression, already-delivered untouched,
//!    refusal/failure/correction still notify).
//! 6. Cross-entry `list_tasks` task history recovery across management/parent-child/peer entries,
//!    filtering, summary-by-default (no full body leak), cross-entry on-demand body read via
//!    `get_result`, and partial-outage resilience (`unavailable_sessions` never hides tasks).

#![cfg(feature = "test-support")]

#[path = "common/desktop.rs"]
mod desktop_common;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use patmat::desktop::{SigningPolicy, VerifiedChain};
use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

const CODEX_WORKER_SID: &str = "11111111-2222-3333-4444-555555555555";
const CODEX_MAIN_SID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const CODEX_ADJACENT_SID: &str = "99999999-8888-7777-6666-555555555555";

struct Phase3Sandbox {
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
    project_alpha: PathBuf,
    project_beta: PathBuf,
}

impl Phase3Sandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm43-")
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
        let project_alpha = root.path().join("proj-alpha");
        let project_beta = root.path().join("proj-beta");
        for d in [
            &bin_dir,
            &home_dir,
            &codex_home.join("sessions/2026/12/18"),
            &config_dir,
            &mock_state,
            &state_dir,
            &apps_dir,
            &project_alpha,
            &project_beta,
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
        fs::write(
            mock_state.join("agents.json"),
            json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p1",
                            "name": "web",
                            "agent": "claude",
                            "agent_status": "idle",
                            "cwd": project_alpha.display().to_string(),
                            "tab_id": "t1",
                            "state_change_seq": 1,
                            "agent_session": {"value": "sess-web", "source": "herdr:agent_session"},
                            "tokens": {"name": "web", "short": "Web", "role": "lead"}
                        },
                        {
                            "pane_id": "w1:p2",
                            "name": "peer",
                            "agent": "codex",
                            "agent_status": "idle",
                            "cwd": project_beta.display().to_string(),
                            "tab_id": "t2",
                            "terminal_id": "term-peer",
                            "state_change_seq": 1,
                            "agent_session": {
                                "agent": "codex",
                                "kind": "id",
                                "value": CODEX_MAIN_SID,
                                "source": "herdr:codex"
                            },
                            "tokens": {"name": "peer", "short": "Peer", "role": "reviewer"}
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        let sb = Phase3Sandbox {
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
            project_alpha,
            project_beta,
        };
        sb.install_mock_herdr();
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

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}

# Strip optional --socket <path>
if [ "${1:-}" = "--socket" ]; then
  shift 2
fi

if [ "${1:-}" = "session" ] && [ "${2:-}" = "list" ]; then
  cat "$state/sessions.json"
  exit 0
fi

if [ -f "$state/fail_herdr.flag" ]; then
  printf '{"error":{"code":"socket_unreachable","message":"simulated session outage"}}\n' >&2
  exit 1
fi

case "${1:-}" in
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
      read)
        target=$1
        sfile="$state/screen_${target//:/_}.txt"
        if [ -f "$sfile" ]; then
          cat "$sfile"
        else
          printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
        fi
        ;;
      rename)
        pane=$1; newname=$2
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$newname" \
          '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
      prompt)
        target=$1; text=$2
        jq -cn --arg p "$target" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries.jsonl"
        tmp=$(mktemp)
        jq --arg t "$target" \
          '.result.agents |= map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 1) + 1) else . end)' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true,"agent_status":"working"}}\n'
        ;;
      start)
        name=$1; kind=""; pane=""; shift
        while [ $# -gt 0 ]; do
          case "$1" in
            --kind) kind=$2; shift 2 ;;
            --pane) pane=$2; shift 2 ;;
            --) shift; break ;;
            *) shift ;;
          esac
        done
        tab_id=$(cat "$state/tab_for_${pane}" 2>/dev/null || echo "tab-1")
        cwd=$(cat "$state/cwd_for_${pane}" 2>/dev/null || echo "/tmp")
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        if [ "$kind" = "codex" ]; then
          csid="11111111-2222-3333-4444-555555555555"
          if [ -f "$state/next_codex_sid.txt" ]; then
            csid=$(cat "$state/next_codex_sid.txt")
            rm -f "$state/next_codex_sid.txt"
          fi
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg cwd "$cwd" \
             --arg sid "$csid" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:$cwd, tab_id:$tab, terminal_id:("term_"+$p), state_change_seq:1, agent_session:{agent:"codex", kind:"id", source:"herdr:codex", value:$sid}, tokens:{name:$n, short:$n}}]' \
            "$state/agents.json" >"$tmp"
        else
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg cwd "$cwd" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:$cwd, tab_id:$tab, state_change_seq:1, agent_session:{value:("sess-"+$p), source:"herdr:agent_session"}, tokens:{name:$n, short:$n}}]' \
            "$state/agents.json" >"$tmp"
        fi
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
        printf '{"result":{"ok":true}}\n'
        ;;
      key)
        pane=$1; shift
        jq -cn --arg p "$pane" --arg k "$*" '{pane:$p, keys:$k}' >>"$state/keys.jsonl"
        printf '{"result":{"ok":true}}\n'
        ;;
      *)
        printf '{"error":{"code":"unknown_subcommand","message":"unknown agent sub %s"}}\n' "$sub" >&2
        exit 2
        ;;
    esac
    ;;
  pane)
    sub=${2:-}; shift 2
    case "$sub" in
      get)
        printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"ws1"}}}\n' "$1"
        ;;
      report-metadata)
        pane=$1; shift
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp); cp "$state/agents.json" "$tmp"
        while [ $# -gt 0 ]; do
          case "$1" in
            --token)
              kv=$2; k=${kv%%=*}; v=${kv#*=}
              jq --arg p "$pane" --arg k "$k" --arg v "$v" \
                '.result.agents |= map(if .pane_id == $p then .tokens[$k] = $v else . end)' "$tmp" >"$tmp.2"
              mv "$tmp.2" "$tmp"
              shift 2 ;;
            --source | --ttl-ms) shift 2 ;;
            *) shift ;;
          esac
        done
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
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
        cwd="/tmp"
        while [ $# -gt 0 ]; do
          case "$1" in
            --cwd) cwd=$2; shift 2 ;;
            *) shift ;;
          esac
        done
        lockdir="$state/tab_seq.lock"
        while ! mkdir "$lockdir" 2>/dev/null; do sleep 0.01; done
        seq=$(cat "$state/tab_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/tab_seq"
        rmdir "$lockdir"
        tab="tab-${seq}"
        pane="w1:p$((90 + seq))"
        printf '%s\n' "$tab" >"$state/tab_for_${pane}"
        printf '%s\n' "$cwd" >"$state/cwd_for_${pane}"
        printf '{"result":{"tab":{"tab_id":"%s"},"root_pane":{"pane_id":"%s"}}}\n' "$tab" "$pane"
        ;;
      close)
        tab=$1
        tmp=$(mktemp)
        jq --arg tab "$tab" '.result.agents |= map(select(.tab_id != $tab))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  *)
    printf '{"error":{"code":"unknown_command","message":"unexpected herdr args: %s"}}\n' "$*" >&2
    exit 2
    ;;
esac
"#;
        let path = self.bin_dir.join("herdr");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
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
        c.env("PATMAT_CONFIG_DIR", &self.config_dir);
        c.env("PATMAT_STATE_DIR", &self.state_dir);
        c.env("PATMAT_SOCKET", &self.socket_path);
        c
    }

    fn run_as(&self, pane: &str, args: &[&str], stdin_opt: Option<&str>) -> Output {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "1");
        c.env("HERDR_PANE_ID", pane);
        c.env("HERDR_SOCKET_PATH", &self.herdr_sock);
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(body) = stdin_opt {
            c.stdin(Stdio::piped());
            let mut child = c.spawn().unwrap();
            if let Some(mut s) = child.stdin.take() {
                s.write_all(body.as_bytes()).unwrap();
            }
            child.wait_with_output().unwrap()
        } else {
            c.stdin(Stdio::null());
            c.output().unwrap()
        }
    }

    fn spawn_as(&self, pane: &str, args: &[&str], stdin_opt: Option<&str>) -> Child {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "1");
        c.env("HERDR_PANE_ID", pane);
        c.env("HERDR_SOCKET_PATH", &self.herdr_sock);
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(body) = stdin_opt {
            c.stdin(Stdio::piped());
            let mut child = c.spawn().unwrap();
            if let Some(mut s) = child.stdin.take() {
                s.write_all(body.as_bytes()).unwrap();
            }
            child
        } else {
            c.stdin(Stdio::null());
            c.spawn().unwrap()
        }
    }

    fn run_manage(&self, args: &[&str], stdin_opt: Option<&str>) -> Output {
        let mut c = self.cmd(args);
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(body) = stdin_opt {
            c.stdin(Stdio::piped());
            let mut child = c.spawn().unwrap();
            if let Some(mut s) = child.stdin.take() {
                s.write_all(body.as_bytes()).unwrap();
            }
            child.wait_with_output().unwrap()
        } else {
            c.stdin(Stdio::null());
            c.output().unwrap()
        }
    }

    fn set_agent_status(&self, pane: &str, status: &str) {
        let raw = fs::read_to_string(self.mock_state.join("agents.json")).unwrap();
        let mut doc: Value = serde_json::from_str(&raw).unwrap();
        if let Some(arr) = doc["result"]["agents"].as_array_mut() {
            for a in arr {
                if a["pane_id"] == pane {
                    a["agent_status"] = Value::String(status.to_string());
                }
            }
        }
        fs::write(
            self.mock_state.join("agents.json"),
            serde_json::to_string(&doc).unwrap(),
        )
        .unwrap();
    }

    fn set_pane_screen(&self, pane: &str, screen_text: &str) {
        let name = format!("screen_{}.txt", pane.replace(':', "_"));
        fs::write(self.mock_state.join(name), screen_text).unwrap();
    }

    fn clear_pane_screen(&self, pane: &str) {
        let name = format!("screen_{}.txt", pane.replace(':', "_"));
        let _ = fs::remove_file(self.mock_state.join(name));
    }

    fn deliveries(&self) -> Vec<Value> {
        let p = self.mock_state.join("deliveries.jsonl");
        let Ok(raw) = fs::read_to_string(p) else {
            return Vec::new();
        };
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    fn deliveries_to(&self, pane: &str) -> Vec<Value> {
        self.deliveries()
            .into_iter()
            .filter(|d| d["pane"] == pane)
            .collect()
    }

    fn rollout_path(&self, filename: &str) -> PathBuf {
        self.codex_home.join("sessions/2026/12/18").join(filename)
    }

    fn init_codex_rollout(&self, filename: &str, session_id: &str, cwd: &Path) -> PathBuf {
        let path = self.rollout_path(filename);
        let header = json!({
            "timestamp": "2026-12-18T00:00:00.000Z",
            "type": "session_meta",
            "payload": {
                "id": session_id,
                "timestamp": "2026-12-18T00:00:00.000Z",
                "cwd": cwd.display().to_string(),
                "originator": "codex_cli_rs",
                "cli_version": "0.100.0"
            }
        });
        fs::write(&path, format!("{header}\n")).unwrap();
        path
    }

    fn append_jsonl(&self, path: &Path, line: &Value) {
        let mut f = OpenOptions::new().append(true).open(path).unwrap();
        writeln!(f, "{line}").unwrap();
        f.sync_all().unwrap();
    }

    fn append_codex_turn_complete(
        &self,
        path: &Path,
        turn_id: &str,
        user_marker: &str,
        commentary: Option<&str>,
        final_answer: &str,
    ) {
        self.append_jsonl(
            path,
            &json!({
                "timestamp": "2026-12-18T00:01:00.000Z",
                "type": "event_msg",
                "payload": { "type": "task_started", "turn_id": turn_id }
            }),
        );
        self.append_jsonl(
            path,
            &json!({
                "timestamp": "2026-12-18T00:01:01.000Z",
                "type": "event_msg",
                "payload": { "type": "user_message", "message": format!("{user_marker} please solve this") }
            }),
        );
        if let Some(comm) = commentary {
            self.append_jsonl(
                path,
                &json!({
                    "timestamp": "2026-12-18T00:01:02.000Z",
                    "type": "response_item",
                    "payload": {
                        "type": "message",
                        "role": "assistant",
                        "phase": "commentary",
                        "content": [{ "type": "output_text", "text": comm }]
                    }
                }),
            );
            self.append_jsonl(
                path,
                &json!({
                    "timestamp": "2026-12-18T00:01:02.500Z",
                    "type": "response_item",
                    "payload": {
                        "type": "function_call_output",
                        "call_id": "call_1",
                        "output": "NOISE_TOOL_OUTPUT_MUST_NOT_LEAK"
                    }
                }),
            );
        }
        self.append_jsonl(
            path,
            &json!({
                "timestamp": "2026-12-18T00:01:05.000Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "phase": "final_answer",
                    "content": [{ "type": "output_text", "text": final_answer }]
                }
            }),
        );
        self.append_jsonl(
            path,
            &json!({
                "timestamp": "2026-12-18T00:01:06.000Z",
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": turn_id,
                    "last_agent_message": final_answer
                }
            }),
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

    fn stop_daemon(&self) {
        let _ = self.run_manage(&["daemon", "stop"], None);
        let deadline = Instant::now() + Duration::from_secs(3);
        while self.socket_path.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for Phase3Sandbox {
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

fn poll_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(40));
    }
    pred()
}

// ---------------------------------------------------------------------------
// AC1: Shared single-subagent turn lifecycle, parent observability & non-interference
// ---------------------------------------------------------------------------

#[test]
fn ac1_shared_subagent_turn_lifecycle_parent_observability_and_non_interference() {
    let sb = Phase3Sandbox::new();
    let worker_rollout =
        sb.init_codex_rollout("rollout-worker.jsonl", CODEX_WORKER_SID, &sb.project_alpha);

    // 1. Parent spawns Codex sub-agent `worker` with Turn 1 initial prompt.
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            sb.project_alpha.to_str().unwrap(),
            "--full-name",
            "worker",
            "--prompt",
            "Parent turn 1 work",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "spawn failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let turn1_ask_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(sp_doc["data"]["initial_turn"], 1);
    assert_eq!(sb.deliveries_to(&child_pane).len(), 1);

    // 2. While Turn 1 is active, management `send` queues durably WITHOUT interrupting Turn 1!
    let mgmt_send = sb.run_manage(
        &["manage", "send", "worker", "-s", "Mgmt T2", "--json"],
        Some("Management secret body for turn 2"),
    );
    assert!(
        mgmt_send.status.success(),
        "manage send failed: {}",
        String::from_utf8_lossy(&mgmt_send.stderr)
    );
    let ms_doc: Value = serde_json::from_slice(&mgmt_send.stdout).unwrap();
    let mgmt_ask_id = ms_doc["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(ms_doc["data"]["delivery"], "queued");
    assert_eq!(ms_doc["data"]["defer_reason"], "turn_active");
    assert_eq!(ms_doc["data"]["task_kind"], "management_send");
    assert_eq!(ms_doc["data"]["result_mode"], "auto_result");
    assert_eq!(
        ms_doc["data"]["parent_instance_id"],
        sp_doc["data"]["parent_instance_id"]
    );
    assert_eq!(
        sb.deliveries_to(&child_pane).len(),
        1,
        "queued management task MUST NOT interrupt active parent Turn 1"
    );

    // 3. Parent cannot cut in line while Turn 1 is open (or management queued) -> ChildWorking (11).
    let cut_in = sb.run_as("w1:p1", &["ask", "worker", "--json"], Some("cut in"));
    assert_eq!(cut_in.status.code(), Some(11));
    let cut_doc: Value = serde_json::from_slice(&cut_in.stdout).unwrap();
    assert_eq!(cut_doc["error"]["code"], "child_working");

    // 4. Close Turn 1 via explicit reply -> queued management task MUST auto-claim Turn 2!
    let rep1 = sb.run_as(
        &child_pane,
        &["reply", &turn1_ask_id, "--json"],
        Some("Turn 1 complete"),
    );
    assert!(rep1.status.success());

    let turn2_delivered = poll_until(Duration::from_secs(4), || {
        sb.deliveries_to(&child_pane).len() == 2
    });
    assert!(
        turn2_delivered,
        "queued management task must auto-deliver Turn 2 once Turn 1 closes"
    );
    let t2_delivery_text = sb.deliveries_to(&child_pane)[1]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(t2_delivery_text.contains(&format!("[pat&mat send {mgmt_ask_id}]")));

    let parent_notifs_before_t2 = sb.deliveries_to("w1:p1").len();

    // 5. While management Turn 2 is OPEN:
    //    - Parent CANNOT start another turn (`child_working`, exit 11).
    let parent_t3_blocked = sb.run_as("w1:p1", &["ask", "worker", "--json"], Some("too early"));
    assert_eq!(parent_t3_blocked.status.code(), Some(11));

    //    - Parent CAN observe status, screen, and results (NO parent-answerable prompt_id issued!).
    sb.set_agent_status(&child_pane, "blocked");
    sb.set_pane_screen(
        &child_pane,
        "Do you want to run `cargo test`?\n› 1. Yes, proceed\n  2. No\nEsc to cancel",
    );
    let peek_out = sb.run_as("w1:p1", &["peek", "worker", "--json"], None);
    assert!(
        peek_out.status.success(),
        "parent peek must remain allowed on management turn: {}",
        String::from_utf8_lossy(&peek_out.stderr)
    );
    let peek_doc: Value = serde_json::from_slice(&peek_out.stdout).unwrap();
    assert_eq!(peek_doc["data"]["turn"], 2);
    assert_eq!(peek_doc["data"]["ask_id"], mgmt_ask_id);
    if !peek_doc["data"]["blocking"].is_null() {
        assert_eq!(peek_doc["data"]["blocking"]["parent_answerable"], false);
        assert!(
            peek_doc["data"]["blocking"]["prompt_id"].is_null(),
            "parent MUST NOT receive a prompt_id on a management-owned turn"
        );
    }

    let who_mine = sb.run_as("w1:p1", &["who", "--mine", "--json"], None);
    assert!(who_mine.status.success());

    let parent_res_child = sb.run_as("w1:p1", &["result", "--child", "worker", "--json"], None);
    assert!(
        parent_res_child.status.success(),
        "parent result --child must be readable on management turn: {}",
        String::from_utf8_lossy(&parent_res_child.stderr)
    );
    let prc_doc: Value = serde_json::from_slice(&parent_res_child.stdout).unwrap();
    assert_eq!(prc_doc["data"]["id"], mgmt_ask_id);
    assert_eq!(prc_doc["data"]["turn"], 2);

    //    - Parent CANNOT interfere: steer, stop, stop --abandon, dismiss, dismiss --force ALL reject (exit 9)!
    let steer_out = sb.run_as("w1:p1", &["steer", "worker", "--json"], Some("nudge"));
    assert_eq!(steer_out.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&steer_out.stdout).unwrap()["error"]["code"],
        "not_authorized"
    );

    let stop_out = sb.run_as("w1:p1", &["stop", "worker", "--json"], None);
    assert_eq!(stop_out.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&stop_out.stdout).unwrap()["error"]["code"],
        "not_authorized"
    );

    let abandon_out = sb.run_as(
        "w1:p1",
        &["stop", "worker", "--turn", "2", "--abandon", "--json"],
        None,
    );
    assert_eq!(abandon_out.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&abandon_out.stdout).unwrap()["error"]["code"],
        "not_authorized"
    );

    let dismiss_force = sb.run_as("w1:p1", &["dismiss", "worker", "--force", "--json"], None);
    assert_eq!(dismiss_force.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&dismiss_force.stdout).unwrap()["error"]["code"],
        "not_authorized"
    );

    //    - Ordinary peer STILL cannot ask/tell/result `worker`; `worker` STILL cannot spawn/ask/tell.
    let peer_res = sb.run_as("w1:p2", &["result", &mgmt_ask_id, "--json"], None);
    assert_eq!(peer_res.status.code(), Some(9));
    let worker_ask = sb.run_as(&child_pane, &["ask", "peer", "--json"], Some("escape"));
    assert_eq!(worker_ask.status.code(), Some(9));

    // 6. Complete management Turn 2 via Codex auto-result -> parent gets ZERO push notifications,
    //    can still inspect result on demand, and can now start Turn 3!
    sb.set_agent_status(&child_pane, "idle");
    sb.set_pane_screen(&child_pane, "› ");
    sb.append_codex_turn_complete(
        &worker_rollout,
        "turn_mgmt_2",
        &format!("[pat&mat send {mgmt_ask_id}]"),
        Some("checking files..."),
        "Mgmt turn 2 auto answer",
    );

    let mgmt_done = poll_until(Duration::from_secs(4), || {
        let out = sb.run_manage(&["manage", "result", &mgmt_ask_id, "--json"], None);
        if !out.status.success() {
            return false;
        }
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        doc["data"]["answer"] == "answered"
    });
    assert!(
        mgmt_done,
        "management send must complete via Codex auto-result"
    );

    let mgmt_res = sb.run_manage(&["manage", "result", &mgmt_ask_id, "--json"], None);
    let mres_doc: Value = serde_json::from_slice(&mgmt_res.stdout).unwrap();
    assert_eq!(mres_doc["data"]["result_source"], "auto_transcript");
    assert_eq!(
        mres_doc["data"]["auto_result"]["body"],
        "Mgmt turn 2 auto answer"
    );
    assert_eq!(mres_doc["data"]["acceptance"], "unverified");
    assert_eq!(mres_doc["data"]["turn"], 2);
    assert_eq!(mres_doc["data"]["turn_state"], "closed");

    // Parent received ZERO push notifications for management Turn 2!
    assert_eq!(
        sb.deliveries_to("w1:p1").len(),
        parent_notifs_before_t2,
        "parent must NOT auto-receive management task bodies/notifications"
    );

    // Parent CAN read Turn 2 result explicitly on demand via `result --child worker --turn 2`
    let parent_t2 = sb.run_as(
        "w1:p1",
        &["result", "--child", "worker", "--turn", "2", "--body-only"],
        None,
    );
    assert!(parent_t2.status.success());
    assert_eq!(
        String::from_utf8_lossy(&parent_t2.stdout).trim(),
        "Mgmt turn 2 auto answer"
    );

    // Parent can now start Turn 3 cleanly on the same monotonic turn sequence!
    let parent_t3 = sb.run_as("w1:p1", &["ask", "worker", "--json"], Some("Parent turn 3"));
    assert!(
        parent_t3.status.success(),
        "parent Turn 3 must succeed after Turn 2 closed: {}",
        String::from_utf8_lossy(&parent_t3.stderr)
    );
    let t3_doc: Value = serde_json::from_slice(&parent_t3.stdout).unwrap();
    assert_eq!(t3_doc["data"]["turn"], 3);
}

// ---------------------------------------------------------------------------
// AC1 + AC5: Management MCP & CLI surface, LegacyBasic vs Full, Ambiguous confirmation
// ---------------------------------------------------------------------------

#[test]
fn ac1_management_mcp_cli_surface_legacy_isolation_and_ambiguous_confirmation() {
    let sb = Phase3Sandbox::new();

    // Offline `--help` checks exit 0 WITHOUT waking daemon!
    for sub in ["send", "tasks"] {
        let help = sb.run_manage(&["manage", sub, "--help"], None);
        assert!(help.status.success());
        assert!(
            !sb.socket_path.exists(),
            "manage {sub} --help must not start daemon"
        );
    }

    // Spawn sub-agent `worker` under parent `web@w1:p1`.
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            sb.project_alpha.to_str().unwrap(),
            "--full-name",
            "worker",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());

    // Pair `claude-desktop` (unambiguous, Full) and `deepseek-desktop` (ambiguous, starts LegacyBasic).
    let claude_ident = patmat::desktop::profile_for_client("claude-desktop")
        .unwrap()
        .expected_identity();
    let ds_ident = patmat::desktop::profile_for_client("deepseek-desktop")
        .unwrap()
        .expected_identity();
    let claude_app = sb.create_mock_app(
        "Claude",
        claude_ident.bundle_id,
        claude_ident.team_id,
        claude_ident.signing_policy,
    );
    let ds_app = sb.create_mock_app(
        "DeepSeek Harness",
        ds_ident.bundle_id,
        ds_ident.team_id,
        ds_ident.signing_policy,
    );
    let claude_chain = claude_disclaimer_chain(&claude_app, &sb.patmat_bin());
    let ds_chain = desktop_common::mock_direct_launch_chain(
        &ds_app,
        ds_ident.bundle_id,
        ds_ident.team_id,
        &sb.patmat_bin(),
    );
    sb.set_mock_chains(&[
        ("claude-desktop", claude_chain),
        ("deepseek-desktop", ds_chain),
    ]);

    assert!(
        sb.run_manage(
            &[
                "manage",
                "pair",
                "claude-desktop",
                "--app",
                claude_app.to_str().unwrap(),
                "--scope",
                "full",
                "--json"
            ],
            None
        )
        .status
        .success()
    );
    assert!(
        sb.run_manage(
            &[
                "manage",
                "pair",
                "deepseek-desktop",
                "--app",
                ds_app.to_str().unwrap(),
                "--scope",
                "legacy_basic",
                "--json"
            ],
            None
        )
        .status
        .success()
    );

    // 1. LegacyBasic desktop MCP sees ONLY 3 tools, gets -32602 on send_message/list_tasks,
    //    and gets `not_authorized` when calling `ask_agent` on sub-agent `worker`.
    let mut ds_legacy = sb.spawn_manage_mcp("deepseek-desktop");
    let _ = ds_legacy.initialize();
    let legacy_names: Vec<String> = ds_legacy.tools_list(2)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(legacy_names, vec!["list_agents", "ask_agent", "get_result"]);
    assert_eq!(
        ds_legacy.call_tool(3, "send_message", json!({"to":"peer","body":"hi"}))["error"]["code"],
        -32602
    );
    assert_eq!(
        ds_legacy.call_tool(4, "list_tasks", json!({}))["error"]["code"],
        -32602
    );
    let sub_deny = ds_legacy.call_tool(5, "ask_agent", json!({"to":"worker","body":"bypass"}));
    assert_eq!(sub_deny["result"]["isError"], true);
    assert_eq!(
        sub_deny["result"]["structuredContent"]["error"]["code"],
        "not_authorized"
    );
    assert_eq!(sb.deliveries().len(), 0);
    ds_legacy.close();

    // 2. Upgrade `deepseek-desktop` (ambiguous provenance): sensitive `send_message` and sub-agent
    //    `ask_agent` MUST enforce local confirmation (deny => auth_denied & 0 deliveries), while
    //    non-sensitive `list_tasks` succeeds!
    assert!(
        sb.run_manage(&["manage", "upgrade", "deepseek-desktop", "--json"], None)
            .status
            .success()
    );
    fs::write(
        sb.state_dir.join("test_sensitive_auth_policy.json"),
        json!({"mode": "deny"}).to_string(),
    )
    .unwrap();
    let mut ds_full = sb.spawn_manage_mcp("deepseek-desktop");
    let _ = ds_full.initialize();
    let lt_ok = ds_full.call_tool(2, "list_tasks", json!({}));
    assert_ne!(lt_ok["result"]["isError"], true);
    let send_denied = ds_full.call_tool(3, "send_message", json!({"to":"peer","body":"nope"}));
    assert_eq!(
        send_denied["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    let ask_sub_denied = ds_full.call_tool(4, "ask_agent", json!({"to":"worker","body":"nope"}));
    assert_eq!(
        ask_sub_denied["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    assert_eq!(sb.deliveries().len(), 0);

    // Approve sensitive auth -> both succeed!
    fs::write(
        sb.state_dir.join("test_sensitive_auth_policy.json"),
        json!({"mode": "approve"}).to_string(),
    )
    .unwrap();
    let ask_sub_ok = ds_full.call_tool(5, "ask_agent", json!({"to":"worker","body":"approved"}));
    assert_ne!(ask_sub_ok["result"]["isError"], true);
    assert_eq!(
        ask_sub_ok["result"]["structuredContent"]["data"]["result_mode"],
        "explicit_reply"
    );
    ds_full.close();

    // 3. Unambiguous Full `claude-desktop` sees all 13 implemented tools and can invoke
    //    `send_message` & `list_tasks` without extra confirmation while unknown tools stay -32602.
    fs::write(
        sb.state_dir.join("test_sensitive_auth_policy.json"),
        json!({"mode": "deny"}).to_string(),
    )
    .unwrap();
    let mut claude_mcp = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude_mcp.initialize();
    let full_names: Vec<String> = claude_mcp.tools_list(2)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        full_names,
        vec![
            "list_agents",
            "ask_agent",
            "get_result",
            "peek_agent",
            "send_message",
            "start_agent",
            "interrupt_agent",
            "answer_dialog",
            "rename_agent",
            "close_agent",
            "list_tasks",
            "cancel_task",
            "resolve_delivery"
        ]
    );
    assert_eq!(
        claude_mcp.call_tool(3, "nonexistent_tool", json!({}))["error"]["code"],
        -32602
    );
    let send_ok =
        claude_mcp.call_tool(4, "send_message", json!({"to":"peer","body":"from claude"}));
    assert_ne!(send_ok["result"]["isError"], true);
    assert_eq!(
        send_ok["result"]["structuredContent"]["data"]["task_kind"],
        "management_send"
    );
    claude_mcp.close();
}

// ---------------------------------------------------------------------------
// AC2: Explicit-reply vs Codex auto-result matching & truthful outcome reporting
// ---------------------------------------------------------------------------

#[test]
fn ac2_explicit_reply_vs_codex_auto_result_fixtures_and_truthful_outcomes() {
    let sb = Phase3Sandbox::new();

    // Seed Main Codex `peer` rollout with stale prior-turn text + adjacent Codex session in same cwd.
    let main_rollout =
        sb.init_codex_rollout("rollout-main.jsonl", CODEX_MAIN_SID, &sb.project_beta);
    sb.append_codex_turn_complete(
        &main_rollout,
        "turn_stale_0",
        "stale prior prompt",
        None,
        "STALE_EARLIER_TURN_ANSWER_MUST_NEVER_MATCH",
    );
    let adjacent_rollout = sb.init_codex_rollout(
        "rollout-adjacent.jsonl",
        CODEX_ADJACENT_SID,
        &sb.project_beta,
    );

    // 1. Ordinary peer `ask` AND management `ask_agent` NEVER auto-close from Codex transcripts!
    let peer_ask = sb.run_as(
        "w1:p1",
        &["ask", "peer", "--json"],
        Some("peer explicit only"),
    );
    assert!(peer_ask.status.success());
    let peer_ask_id = serde_json::from_slice::<Value>(&peer_ask.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mgmt_ask = sb.run_manage(
        &["manage", "ask", "peer", "--json"],
        Some("mgmt explicit only"),
    );
    assert!(mgmt_ask.status.success());
    let mgmt_ask_id = serde_json::from_slice::<Value>(&mgmt_ask.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Write matching task_complete lines to `peer`'s rollout for BOTH explicit asks.
    sb.append_codex_turn_complete(
        &main_rollout,
        "turn_explicit_1",
        &format!("[pat&mat ask {peer_ask_id}]"),
        None,
        "Should NOT auto-complete peer ask",
    );
    sb.append_codex_turn_complete(
        &main_rollout,
        "turn_explicit_2",
        &format!("[pat&mat ask {mgmt_ask_id}]"),
        None,
        "Should NOT auto-complete mgmt ask_agent",
    );
    thread::sleep(Duration::from_millis(200));

    let p_res = sb.run_as("w1:p1", &["result", &peer_ask_id, "--json"], None);
    let p_doc: Value = serde_json::from_slice(&p_res.stdout).unwrap();
    assert_eq!(p_doc["data"]["answer"], "pending");
    assert_eq!(p_doc["data"]["result_mode"], "explicit_reply");
    assert!(p_doc["data"]["auto_result"].is_null());

    let m_res = sb.run_manage(&["manage", "result", &mgmt_ask_id, "--json"], None);
    let m_doc: Value = serde_json::from_slice(&m_res.stdout).unwrap();
    assert_eq!(m_doc["data"]["answer"], "pending");
    assert_eq!(m_doc["data"]["result_mode"], "explicit_reply");
    assert!(m_doc["data"]["auto_result"].is_null());

    // 2. Management `send` to Codex: adjacent session in SAME cwd MUST be ignored; real session matches!
    let send_1 = sb.run_manage(
        &["manage", "send", "peer", "-s", "Real Codex send", "--json"],
        Some("Compute result"),
    );
    assert!(send_1.status.success());
    let send_1_id = serde_json::from_slice::<Value>(&send_1.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Write the EXACT marker into the ADJACENT session first -> MUST NOT match!
    sb.append_codex_turn_complete(
        &adjacent_rollout,
        "turn_adj_1",
        &format!("[pat&mat send {send_1_id}]"),
        None,
        "WRONG_ADJACENT_SESSION_OUTPUT",
    );
    thread::sleep(Duration::from_millis(180));
    let still_pending: Value = serde_json::from_slice(
        &sb.run_manage(&["manage", "result", &send_1_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(
        still_pending["data"]["answer"], "pending",
        "adjacent Codex session in same cwd must NEVER match"
    );

    // Append a truncated partial JSON line first (must stay pending), then complete line on real rollout.
    {
        let mut f = OpenOptions::new().append(true).open(&main_rollout).unwrap();
        write!(
            f,
            "{{\"type\":\"event_msg\",\"payload\":{{\"type\":\"task_started\""
        )
        .unwrap();
        f.sync_all().unwrap();
    }
    thread::sleep(Duration::from_millis(120));
    let still_pending_partial: Value = serde_json::from_slice(
        &sb.run_manage(&["manage", "result", &send_1_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(still_pending_partial["data"]["answer"], "pending");

    // Finish newline & write real turn with commentary + tool output noise + final answer.
    {
        let mut f = OpenOptions::new().append(true).open(&main_rollout).unwrap();
        writeln!(f, "}}}}").unwrap();
        f.sync_all().unwrap();
    }
    sb.append_codex_turn_complete(
        &main_rollout,
        "turn_real_1",
        &format!("[pat&mat send {send_1_id}]"),
        Some("INTERIM_COMMENTARY_MUST_BE_IGNORED"),
        "VERIFIED_CODEX_FINAL_ANSWER",
    );

    let r1 = sb.run_manage(
        &["manage", "result", &send_1_id, "--wait", "5", "--json"],
        None,
    );
    assert!(r1.status.success());
    let r1_doc: Value = serde_json::from_slice(&r1.stdout).unwrap();
    assert_eq!(r1_doc["data"]["answer"], "answered");
    assert_eq!(r1_doc["data"]["acceptance"], "unverified");
    assert_eq!(r1_doc["data"]["result_source"], "auto_transcript");
    assert_eq!(r1_doc["data"]["result_availability"], "available");
    assert_eq!(
        r1_doc["data"]["auto_result"]["body"],
        "VERIFIED_CODEX_FINAL_ANSWER"
    );

    // 3. Duplicate `last_agent_message` carry-over -> `no_output` (keeps explicit reply path open!).
    let send_dup = sb.run_manage(&["manage", "send", "peer", "--json"], Some("Dup check"));
    let send_dup_id = serde_json::from_slice::<Value>(&send_dup.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:02:00.000Z","type":"event_msg","payload":{"type":"task_started","turn_id":"turn_dup"}}),
    );
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:02:01.000Z","type":"event_msg","payload":{"type":"user_message","message":format!("[pat&mat send {send_dup_id}] dup")}}),
    );
    // Only `task_complete` repeating the EXACT prior turn's `last_agent_message`, with NO new assistant message!
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:02:02.000Z","type":"event_msg","payload":{"type":"task_complete","turn_id":"turn_dup","last_agent_message":"VERIFIED_CODEX_FINAL_ANSWER"}}),
    );
    let r_dup = sb.run_manage(
        &["manage", "result", &send_dup_id, "--wait", "5", "--json"],
        None,
    );
    assert_eq!(r_dup.status.code(), Some(14));
    let r_dup_doc: Value = serde_json::from_slice(&r_dup.stdout).unwrap();
    assert_eq!(r_dup_doc["data"]["result_availability"], "no_output");
    assert_eq!(r_dup_doc["data"]["result_status"], "no_output");
    assert!(
        r_dup_doc["data"]["completed_at"].is_null(),
        "NoOutput must not set completed_at: {r_dup_doc}"
    );
    {
        let ro = Store::open_readonly(&sb.state_dir).unwrap();
        let rec = ro.get_ask_record(&send_dup_id).unwrap().unwrap();
        let meta = rec.task_meta.as_ref().unwrap();
        assert_eq!(meta.completed_at, None);
        assert!(meta.auto_result_saved_at.is_some());
    }
    // Explicit reply fallback STILL works and records completed_at!
    assert!(
        sb.run_as(
            "w1:p2",
            &["reply", &send_dup_id, "--json"],
            Some("Explicit fallback answer")
        )
        .status
        .success()
    );
    {
        let ro = Store::open_readonly(&sb.state_dir).unwrap();
        let rec = ro.get_ask_record(&send_dup_id).unwrap().unwrap();
        assert!(rec.task_meta.as_ref().unwrap().completed_at.is_some());
    }

    // 4. Clarification, interrupted, and failed outcomes reported truthfully.
    let send_clar = sb.run_manage(&["manage", "send", "peer", "--json"], Some("Clarify"));
    let send_clar_id = serde_json::from_slice::<Value>(&send_clar.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_codex_turn_complete(
        &main_rollout,
        "turn_clar",
        &format!("[pat&mat send {send_clar_id}]"),
        None,
        "Which database environment should I target (staging or production)?",
    );
    let r_clar = sb.run_manage(
        &["manage", "result", &send_clar_id, "--wait", "5", "--json"],
        None,
    );
    assert!(r_clar.status.success());
    let r_clar_doc: Value = serde_json::from_slice(&r_clar.stdout).unwrap();
    assert_eq!(r_clar_doc["data"]["result_status"], "clarification");
    assert_eq!(r_clar_doc["data"]["result_availability"], "clarification");
    assert_eq!(r_clar_doc["data"]["acceptance"], "unverified");

    let send_int = sb.run_manage(&["manage", "send", "peer", "--json"], Some("Interrupt me"));
    let send_int_id = serde_json::from_slice::<Value>(&send_int.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:03:00.000Z","type":"event_msg","payload":{"type":"task_started","turn_id":"turn_int"}}),
    );
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:03:01.000Z","type":"event_msg","payload":{"type":"user_message","message":format!("[pat&mat send {send_int_id}] go")}}),
    );
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:03:02.000Z","type":"event_msg","payload":{"type":"turn_aborted","reason":"interrupted"}}),
    );
    let r_int = sb.run_manage(
        &["manage", "result", &send_int_id, "--wait", "5", "--json"],
        None,
    );
    assert_eq!(r_int.status.code(), Some(14));
    let r_int_doc: Value = serde_json::from_slice(&r_int.stdout).unwrap();
    assert_eq!(r_int_doc["error"]["code"], "interrupted");
    assert_eq!(r_int_doc["data"]["result_availability"], "interrupted");

    let send_fail = sb.run_manage(&["manage", "send", "peer", "--json"], Some("Fail me"));
    let send_fail_id = serde_json::from_slice::<Value>(&send_fail.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:04:00.000Z","type":"event_msg","payload":{"type":"task_started","turn_id":"turn_fail"}}),
    );
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:04:01.000Z","type":"event_msg","payload":{"type":"user_message","message":format!("[pat&mat send {send_fail_id}] fail")}}),
    );
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:04:02.000Z","type":"event_msg","payload":{"type":"task_failed","message":"tool sandbox failed"}}),
    );
    let r_fail = sb.run_manage(
        &["manage", "result", &send_fail_id, "--wait", "5", "--json"],
        None,
    );
    assert_eq!(r_fail.status.code(), Some(14));
    let r_fail_doc: Value = serde_json::from_slice(&r_fail.stdout).unwrap();
    assert_eq!(r_fail_doc["data"]["result_status"], "failed");
    assert_eq!(r_fail_doc["data"]["result_availability"], "failed");

    // 5. Unmatchable Codex turn + idle child: NEVER treated as answer or acceptance; explicit reply works!
    fs::write(
        sb.mock_state.join("next_codex_sid.txt"),
        "77777777-6666-5555-4444-333333333333",
    )
    .unwrap();
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            sb.project_alpha.to_str().unwrap(),
            "--full-name",
            "unmatchable-worker",
            "--prompt",
            "No rollout file exists for this worker",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let um_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let um_ask_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Child becomes idle with ZERO rollout file -> must mark `unmatched` + `awaiting_reply` (NOT answered!)
    sb.set_agent_status(&um_pane, "idle");
    let um_res = sb.run_as("w1:p1", &["result", &um_ask_id, "--json"], None);
    assert_eq!(um_res.status.code(), Some(14));
    let um_doc: Value = serde_json::from_slice(&um_res.stdout).unwrap();
    assert_eq!(um_doc["data"]["answer"], "pending");
    assert_eq!(um_doc["data"]["turn_state"], "awaiting_reply");
    assert_eq!(um_doc["data"]["result_availability"], "unmatched");
    assert_eq!(um_doc["data"]["acceptance"], "unverified");

    // Explicit `reply` path remains open and closes Turn 1 cleanly!
    assert!(
        sb.run_as(
            &um_pane,
            &["reply", &um_ask_id, "--json"],
            Some("Manual reply after unmatched")
        )
        .status
        .success()
    );
    let um_done: Value = serde_json::from_slice(
        &sb.run_as("w1:p1", &["result", &um_ask_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(um_done["data"]["answer"], "answered");
    assert_eq!(
        um_done["data"]["reply"]["body"],
        "Manual reply after unmatched"
    );
}

// ---------------------------------------------------------------------------
// AC3: Auto-result + Explicit reply reconciliation in BOTH arrival orders
// ---------------------------------------------------------------------------

#[test]
fn ac3_auto_result_and_explicit_reply_reconciliation_both_orders() {
    let sb = Phase3Sandbox::new();
    let worker_rollout =
        sb.init_codex_rollout("rollout-rec.jsonl", CODEX_WORKER_SID, &sb.project_alpha);

    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            sb.project_alpha.to_str().unwrap(),
            "--full-name",
            "reconciler",
            "--prompt",
            "Turn 1 dedup test",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let t1_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // --- Order A1: Auto-result arrives first, then explicit reply with IDENTICAL normalized body ---
    sb.append_codex_turn_complete(
        &worker_rollout,
        "rec_t1",
        &format!("[pat&mat ask {t1_id}]"),
        None,
        "Same final result",
    );
    let t1_auto_done = poll_until(Duration::from_secs(4), || {
        sb.deliveries_to("w1:p1")
            .iter()
            .any(|d| d["text"].as_str().unwrap_or("").contains(&t1_id))
    });
    if !t1_auto_done {
        let diag = sb.run_as("w1:p1", &["result", &t1_id, "--json"], None);
        panic!(
            "parent must receive auto-result notification for Turn 1\nresult={}\ndeliveries={:?}",
            String::from_utf8_lossy(&diag.stdout),
            sb.deliveries()
        );
    }
    let notifs_after_t1_auto = sb.deliveries_to("w1:p1").len();

    let rep1 = sb.run_as(
        &child_pane,
        &["reply", &t1_id, "--json"],
        Some("  Same final result  \n"),
    );
    assert!(rep1.status.success());
    let rep1_doc: Value = serde_json::from_slice(&rep1.stdout).unwrap();
    assert_eq!(rep1_doc["data"]["result_source"], "explicit_reply");
    assert_eq!(rep1_doc["data"]["discrepancy"]["detected"], false);
    assert_eq!(
        rep1_doc["data"]["discrepancy"]["revisions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // Dedup: ZERO duplicate notification delivered to parent!
    assert_eq!(
        sb.deliveries_to("w1:p1").len(),
        notifs_after_t1_auto,
        "identical explicit reply after auto-result MUST NOT double-notify initiator"
    );

    // --- Order A2: Auto-result arrives first, then explicit reply with DIFFERENT body -> explicit wins + notifies! ---
    let ask2 = sb.run_as(
        "w1:p1",
        &["ask", "reconciler", "--json"],
        Some("Turn 2 correction test"),
    );
    assert!(ask2.status.success());
    let ask2_doc: Value = serde_json::from_slice(&ask2.stdout).unwrap();
    let t2_id = ask2_doc["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(ask2_doc["data"]["turn"], 2);

    sb.append_codex_turn_complete(
        &worker_rollout,
        "rec_t2",
        &format!("[pat&mat ask {t2_id}]"),
        None,
        "Initial auto summary",
    );
    assert!(poll_until(Duration::from_secs(4), || {
        sb.deliveries_to("w1:p1")
            .iter()
            .any(|d| d["text"].as_str().unwrap_or("").contains(&t2_id))
    }));
    let notifs_before_corr = sb.deliveries_to("w1:p1").len();

    let rep2 = sb.run_as(
        &child_pane,
        &["reply", &t2_id, "--json"],
        Some("Authoritative corrected explicit answer"),
    );
    assert!(rep2.status.success());
    let rep2_doc: Value = serde_json::from_slice(&rep2.stdout).unwrap();
    assert_eq!(
        rep2_doc["data"]["result_source"],
        "explicit_reply_corrected"
    );
    assert_eq!(
        rep2_doc["data"]["reply"]["body"],
        "Authoritative corrected explicit answer"
    );
    assert_eq!(
        rep2_doc["data"]["auto_result"]["body"],
        "Initial auto summary"
    );
    assert_eq!(rep2_doc["data"]["discrepancy"]["detected"], true);
    assert!(rep2_doc["data"]["discrepancy"]["notified_at"].is_i64());
    assert_eq!(
        rep2_doc["data"]["discrepancy"]["revisions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(rep2_doc["data"]["turn_state"], "closed");

    // Correction notification WAS delivered to parent (`corrected=true`)!
    let p1_delivs = sb.deliveries_to("w1:p1");
    assert_eq!(p1_delivs.len(), notifs_before_corr + 1);
    assert!(
        p1_delivs.last().unwrap()["text"]
            .as_str()
            .unwrap()
            .contains("corrected=true")
    );

    // --- Order B: Explicit reply commits FIRST, then late Codex auto-result arrives with differing text ---
    let ask3 = sb.run_as(
        "w1:p1",
        &["ask", "reconciler", "--json"],
        Some("Turn 3 explicit-first test"),
    );
    assert!(ask3.status.success());
    let ask3_doc: Value = serde_json::from_slice(&ask3.stdout).unwrap();
    let t3_id = ask3_doc["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        ask3_doc["data"]["turn"], 3,
        "Turn 2 reconciliation must not double-advance or corrupt Turn 3"
    );

    assert!(
        sb.run_as(
            &child_pane,
            &["reply", &t3_id, "--json"],
            Some("Explicit answer won first"),
        )
        .status
        .success()
    );
    let notifs_after_t3_explicit = sb.deliveries_to("w1:p1").len();

    // Now Codex finishes writing a differing final output to the rollout file!
    sb.append_codex_turn_complete(
        &worker_rollout,
        "rec_t3",
        &format!("[pat&mat ask {t3_id}]"),
        None,
        "Late differing auto output",
    );
    let late_recorded = poll_until(Duration::from_secs(4), || {
        let out = sb.run_as("w1:p1", &["result", &t3_id, "--json"], None);
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        doc["data"]["auto_result"]["body"] == "Late differing auto output"
    });
    assert!(
        late_recorded,
        "late auto-result after explicit reply must be recorded for discrepancy trace"
    );

    let t3_res: Value = serde_json::from_slice(
        &sb.run_as("w1:p1", &["result", &t3_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(t3_res["data"]["reply"]["body"], "Explicit answer won first");
    assert_eq!(t3_res["data"]["result_source"], "explicit_reply");
    assert_eq!(t3_res["data"]["discrepancy"]["detected"], true);
    assert_eq!(t3_res["data"]["turn_state"], "closed");
    assert_eq!(
        sb.deliveries_to("w1:p1").len(),
        notifs_after_t3_explicit,
        "late auto-result after explicit reply must not re-notify or reopen turn"
    );

    // Turn 4 still advances cleanly!
    let ask4 = sb.run_as(
        "w1:p1",
        &["ask", "reconciler", "--json"],
        Some("Turn 4 clean"),
    );
    assert!(ask4.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&ask4.stdout).unwrap()["data"]["turn"],
        4
    );
}

// ---------------------------------------------------------------------------
// AC4: Success-notification suppression, bystanders, restart & non-suppression on refusal
// ---------------------------------------------------------------------------

#[test]
fn ac4_success_notification_suppression_peer_parent_bystander_and_restart() {
    let sb = Phase3Sandbox::new();

    // 1. Peer ask + active original-initiator wait (`ask --wait`) -> suppresses unstarted success notification!
    let wait_child = sb.spawn_as(
        "w1:p1",
        &["ask", "peer", "--wait", "10", "--json"],
        Some("Answer while I wait"),
    );

    // Wait for ask to be delivered to `peer@w1:p2` and extract ask_id.
    let delivered = poll_until(Duration::from_secs(4), || {
        !sb.deliveries_to("w1:p2").is_empty()
    });
    assert!(delivered);
    let ask_text = sb.deliveries_to("w1:p2")[0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let marker_start = ask_text.find("[pat&mat ask ").unwrap() + "[pat&mat ask ".len();
    let marker_end = ask_text[marker_start..].find(']').unwrap() + marker_start;
    let peer_ask_id = ask_text[marker_start..marker_end].to_string();

    // Give the CLI a tiny moment to enter `get_result --wait` as original initiator.
    thread::sleep(Duration::from_millis(120));

    let rep_out = sb.run_as(
        "w1:p2",
        &["reply", &peer_ask_id, "--json"],
        Some("Direct waited success answer"),
    );
    assert!(rep_out.status.success());

    let wait_out = wait_child.wait_with_output().unwrap();
    assert!(
        wait_out.status.success(),
        "ask --wait failed: {}",
        String::from_utf8_lossy(&wait_out.stderr)
    );
    let wait_doc: Value = serde_json::from_slice(&wait_out.stdout).unwrap();
    assert_eq!(
        wait_doc["data"]["reply"]["body"],
        "Direct waited success answer"
    );
    assert_eq!(wait_doc["data"]["notification"], "skipped");
    assert_eq!(wait_doc["data"]["notification_suppressed"], true);
    assert_eq!(
        sb.deliveries_to("w1:p1").len(),
        0,
        "unstarted success notification MUST be suppressed when original initiator received it via active wait"
    );

    // Restart daemon -> suppression persists across restart and NEVER regenerates notification!
    sb.stop_daemon();
    let after_restart: Value = serde_json::from_slice(
        &sb.run_as("w1:p1", &["result", &peer_ask_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(after_restart["data"]["notification"], "skipped");
    assert_eq!(after_restart["data"]["notification_suppressed"], true);
    assert_eq!(sb.deliveries_to("w1:p1").len(), 0);

    // 2. Active original-initiator wait on REFUSAL MUST NOT suppress refusal notification!
    let refuse_wait = sb.spawn_as(
        "w1:p1",
        &["ask", "peer", "--wait", "10", "--json"],
        Some("Please refuse this"),
    );
    assert!(poll_until(Duration::from_secs(4), || sb
        .deliveries_to("w1:p2")
        .len()
        == 2));
    let ask2_text = sb.deliveries_to("w1:p2")[1]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let m2_start = ask2_text.find("[pat&mat ask ").unwrap() + "[pat&mat ask ".len();
    let m2_end = ask2_text[m2_start..].find(']').unwrap() + m2_start;
    let refuse_ask_id = ask2_text[m2_start..m2_end].to_string();

    thread::sleep(Duration::from_millis(120));
    let ref_rep = sb.run_as(
        "w1:p2",
        &["reply", &refuse_ask_id, "--refuse", "--json"],
        Some("Cannot comply without user consent"),
    );
    assert!(ref_rep.status.success());
    let rw_out = refuse_wait.wait_with_output().unwrap();
    assert!(rw_out.status.success());
    let rw_doc: Value = serde_json::from_slice(&rw_out.stdout).unwrap();
    assert_eq!(rw_doc["data"]["reply"]["kind"], "refusal");
    assert_eq!(
        sb.deliveries_to("w1:p1").len(),
        1,
        "refusal notification MUST NOT be suppressed even when initiator is waiting"
    );

    // 3. Already-delivered notification is UNAFFECTED by later initiator pull!
    let ask3 = sb.run_as(
        "w1:p1",
        &["ask", "peer", "--json"],
        Some("Reply before pull"),
    );
    let ask3_id = serde_json::from_slice::<Value>(&ask3.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let rep3 = sb.run_as(
        "w1:p2",
        &["reply", &ask3_id, "--json"],
        Some("Already notified"),
    );
    assert!(rep3.status.success());
    assert_eq!(sb.deliveries_to("w1:p1").len(), 2);
    let pull3: Value = serde_json::from_slice(
        &sb.run_as("w1:p1", &["result", &ask3_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(pull3["data"]["notification"], "delivered");
    assert!(pull3["data"]["notification_suppressed"].is_null());

    // 4. Bystander query (recipient `peer` & management `list_tasks` / `manage result`) NEVER
    //    suppresses a `pending` notification, whereas original initiator pull suppresses it!
    //    (FIX-10.7 & FIX-10.9 #2: hold `w1:p1` with an unsent draft so the notification genuinely
    //    stays `pending` in both v6 `notification_jobs` and legacy `notifications`.)
    let ask4 = sb.run_as(
        "w1:p1",
        &["ask", "peer", "--json"],
        Some("Pending notif check"),
    );
    let ask4_id = serde_json::from_slice::<Value>(&ask4.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let delivs_before_ask4_reply = sb.deliveries_to("w1:p1").len();
    sb.set_pane_screen(
        "w1:p1",
        "› unsent draft holding ask4 pending\n  ? for shortcuts\n",
    );
    let rep4 = sb.run_as(
        "w1:p2",
        &["reply", &ask4_id, "--json"],
        Some("Answer for bystander test"),
    );
    assert!(rep4.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&rep4.stdout).unwrap()["data"]["notification"],
        "pending"
    );
    assert_eq!(sb.deliveries_to("w1:p1").len(), delivs_before_ask4_reply);
    // Bystander recipient pull + management `list_tasks` + management `result`:
    let bystander_peer = sb.run_as("w1:p2", &["result", &ask4_id, "--json"], None);
    assert!(bystander_peer.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&bystander_peer.stdout).unwrap()["data"]["notification"],
        "pending"
    );
    let tasks_browse = sb.run_manage(&["manage", "tasks", "--json"], None);
    assert!(tasks_browse.status.success());
    let mgmt_bystander = sb.run_manage(&["manage", "result", &ask4_id, "--json"], None);
    assert!(mgmt_bystander.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&mgmt_bystander.stdout).unwrap()["data"]["notification"],
        "pending",
        "bystander queries and list_tasks MUST NOT suppress original initiator's pending notification"
    );

    // Now the ORIGINAL initiator (`web@w1:p1`) actively pulls `result <ask4_id>` -> suppressed!
    let orig_pull: Value = serde_json::from_slice(
        &sb.run_as("w1:p1", &["result", &ask4_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(orig_pull["data"]["notification"], "skipped");
    assert_eq!(orig_pull["data"]["notification_suppressed"], true);
    // Clearing the draft afterwards MUST NOT resurrect the suppressed notification!
    sb.clear_pane_screen("w1:p1");
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        sb.deliveries_to("w1:p1").len(),
        delivs_before_ask4_reply,
        "suppressed pending success notification MUST NOT deliver after draft clears"
    );

    // 5. Parent-child Codex auto-result active wait -> suppresses unstarted success auto-result
    //    notification while returning the matched auto-result cleanly to the waiting parent!
    let child_rollout = sb.init_codex_rollout(
        "rollout-sup-child.jsonl",
        CODEX_WORKER_SID,
        &sb.project_alpha,
    );
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            sb.project_alpha.to_str().unwrap(),
            "--full-name",
            "sup-worker",
            "--prompt",
            "Wait-suppressed Codex turn",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_ask_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();
    let parent_notifs_before_child_wait = sb.deliveries_to("w1:p1").len();

    let parent_wait = sb.spawn_as(
        "w1:p1",
        &["result", "--child", "sup-worker", "--wait", "10", "--json"],
        None,
    );
    thread::sleep(Duration::from_millis(120));
    sb.append_codex_turn_complete(
        &child_rollout,
        "sup_child_t1",
        &format!("[pat&mat ask {child_ask_id}]"),
        None,
        "Parent waited auto-result body",
    );
    let pw_out = parent_wait.wait_with_output().unwrap();
    assert!(
        pw_out.status.success(),
        "parent result --wait failed: {}",
        String::from_utf8_lossy(&pw_out.stderr)
    );
    let pw_doc: Value = serde_json::from_slice(&pw_out.stdout).unwrap();
    assert_eq!(
        pw_doc["data"]["auto_result"]["body"],
        "Parent waited auto-result body"
    );
    assert_eq!(pw_doc["data"]["notification"], "skipped");
    assert_eq!(pw_doc["data"]["notification_suppressed"], true);
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        sb.deliveries_to("w1:p1").len(),
        parent_notifs_before_child_wait,
        "parent-child Codex auto-result notification MUST be suppressed when parent actively waited for it"
    );
}

// ---------------------------------------------------------------------------
// AC5: Cross-entry task history (`list_tasks`), filtering, summary-only & partial outage
// ---------------------------------------------------------------------------

#[test]
fn ac5_cross_entry_list_tasks_filters_on_demand_body_and_partial_outage() {
    let sb = Phase3Sandbox::new();
    let main_rollout =
        sb.init_codex_rollout("rollout-hist.jsonl", CODEX_MAIN_SID, &sb.project_beta);

    // Pair Full `claude-desktop` for cross-entry MCP verification.
    let claude_ident = patmat::desktop::profile_for_client("claude-desktop")
        .unwrap()
        .expected_identity();
    let claude_app = sb.create_mock_app(
        "Claude",
        claude_ident.bundle_id,
        claude_ident.team_id,
        claude_ident.signing_policy,
    );
    sb.set_mock_chains(&[(
        "claude-desktop",
        claude_disclaimer_chain(&claude_app, &sb.patmat_bin()),
    )]);
    assert!(
        sb.run_manage(
            &[
                "manage",
                "pair",
                "claude-desktop",
                "--app",
                claude_app.to_str().unwrap(),
                "--scope",
                "full",
                "--json"
            ],
            None
        )
        .status
        .success()
    );

    let secret_prompt = "CONFIDENTIAL_PROMPT_BODY_987654321";
    let secret_reply = "CONFIDENTIAL_REPLY_BODY_123456789";

    // 1. Create tasks across all 3 origins:
    //    (a) Management CLI `send` -> completed via Codex auto-result
    let cli_send = sb.run_manage(
        &["manage", "send", "peer", "-s", "Beta audit", "--json"],
        Some(secret_prompt),
    );
    assert!(cli_send.status.success());
    let cli_send_doc: Value = serde_json::from_slice(&cli_send.stdout).unwrap();
    let cli_send_id = cli_send_doc["data"]["id"].as_str().unwrap().to_string();
    let cli_send_op_id = cli_send_doc["data"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_codex_turn_complete(
        &main_rollout,
        "hist_t1",
        &format!("[pat&mat send {cli_send_id}]"),
        None,
        secret_reply,
    );
    assert!(
        sb.run_manage(
            &["manage", "result", &cli_send_id, "--wait", "5", "--json"],
            None
        )
        .status
        .success()
    );

    //    (b) Parent `spawn --prompt` -> in-flight parent-child task in `proj-alpha`
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            sb.project_alpha.to_str().unwrap(),
            "--full-name",
            "alpha-child",
            "--prompt",
            "Alpha child task body",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let child_ask_id =
        serde_json::from_slice::<Value>(&sp.stdout).unwrap()["data"]["initial_ask_id"]
            .as_str()
            .unwrap()
            .to_string();

    //    (c) Ordinary peer ask (`web -> peer`) -> in-flight peer ask
    let peer_ask = sb.run_as(
        "w1:p1",
        &["ask", "peer", "-s", "Peer review", "--json"],
        Some("Peer review body"),
    );
    assert!(peer_ask.status.success());
    let peer_ask_id = serde_json::from_slice::<Value>(&peer_ask.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Query `list_tasks` from Full Desktop MCP (`claude-desktop`):
    //    - Recovers ALL 3 tasks across entries.
    //    - Summary-by-default: ZERO secret prompt/reply body leakage!
    //    - Filters by project, agent, status (`in_flight` vs `historical`), kind, and limit.
    let mut claude = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude.initialize();

    let all_resp = claude.call_tool(2, "list_tasks", json!({}));
    assert_ne!(all_resp["result"]["isError"], true);
    let all_serialized = serde_json::to_string(&all_resp).unwrap();
    assert!(
        !all_serialized.contains(secret_prompt) && !all_serialized.contains(secret_reply),
        "list_tasks MUST return summary-only and never leak full prompt/reply bodies"
    );
    let all_tasks = all_resp["result"]["structuredContent"]["data"]["tasks"]
        .as_array()
        .unwrap();
    assert_eq!(all_tasks.len(), 3);
    let ids: Vec<&str> = all_tasks
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&cli_send_id.as_str()));
    assert!(ids.contains(&child_ask_id.as_str()));
    assert!(ids.contains(&peer_ask_id.as_str()));

    let proj_alpha_tasks = claude.call_tool(3, "list_tasks", json!({"project": "proj-alpha"}))
        ["result"]["structuredContent"]["data"]["tasks"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(proj_alpha_tasks.len(), 1);
    assert_eq!(proj_alpha_tasks[0]["id"], child_ask_id);

    let in_flight_tasks = claude.call_tool(4, "list_tasks", json!({"status": "in_flight"}))
        ["result"]["structuredContent"]["data"]["tasks"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(in_flight_tasks.len(), 2);

    let historical_tasks = claude.call_tool(5, "list_tasks", json!({"status": "historical"}))
        ["result"]["structuredContent"]["data"]["tasks"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(historical_tasks.len(), 1);
    assert_eq!(historical_tasks[0]["id"], cli_send_id);

    let kind_tasks = claude.call_tool(6, "list_tasks", json!({"kind": "peer_ask"}))
        ["result"]["structuredContent"]["data"]["tasks"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(kind_tasks.len(), 1);
    assert_eq!(kind_tasks[0]["id"], peer_ask_id);

    // 3. Cross-entry on-demand body read: `claude-desktop` reads CLI-originated task by `operation_id`
    //    WITHOUT rewriting original initiator (`from.id` stays `mgr:cli:<uid>`)!
    let cross_get = claude.call_tool(7, "get_result", json!({"operation_id": cli_send_op_id}));
    assert_ne!(cross_get["result"]["isError"], true);
    assert_eq!(
        cross_get["result"]["structuredContent"]["data"]["auto_result"]["body"],
        secret_reply
    );
    assert!(
        cross_get["result"]["structuredContent"]["data"]["from"]["id"]
            .as_str()
            .unwrap()
            .starts_with("mgr:cli:"),
        "cross-entry get_result must preserve original initiator"
    );
    claude.close();

    // 4. Partial outage resilience: simulate host session failure -> `patmat manage tasks` STILL
    //    succeeds, reports `unavailable_sessions`, and hides ZERO durable tasks!
    fs::write(sb.mock_state.join("fail_herdr.flag"), "1").unwrap();
    let outage_tasks = sb.run_manage(&["manage", "tasks", "--json"], None);
    assert!(
        outage_tasks.status.success(),
        "list_tasks must succeed during partial host outage: {}",
        String::from_utf8_lossy(&outage_tasks.stderr)
    );
    let outage_doc: Value = serde_json::from_slice(&outage_tasks.stdout).unwrap();
    assert_eq!(outage_doc["data"]["tasks"].as_array().unwrap().len(), 3);
    assert!(
        !outage_doc["data"]["unavailable_sessions"]
            .as_array()
            .unwrap()
            .is_empty(),
        "unavailable_sessions must report unreachable host/session without hiding tasks"
    );
}

#[test]
fn codex_transcript_truncation_and_corrupt_middle_line_fail_closed() {
    let sb = Phase3Sandbox::new();
    let main_rollout = sb.init_codex_rollout(
        "rollout-2026-12-18T00-00-00-main.jsonl",
        CODEX_MAIN_SID,
        &sb.project_beta,
    );
    // Seed a completed prior turn so `baseline_offset` is strictly positive!
    sb.append_codex_turn_complete(
        &main_rollout,
        "turn_prior_0",
        "prior prompt before test",
        None,
        "STALE_PRIOR_TURN_OUTPUT",
    );

    assert!(
        sb.run_manage(&["daemon", "start", "--json"], None)
            .status
            .success()
    );

    // 1. Truncate rollout strictly below `baseline_offset` -> `unmatched`, NEVER stale tail!
    let send_trunc = sb.run_manage(
        &["manage", "send", "peer", "-s", "Truncated Codex", "--json"],
        Some("Check truncation boundary"),
    );
    assert!(send_trunc.status.success());
    let trunc_id = serde_json::from_slice::<Value>(&send_trunc.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Re-write rollout with only header (strictly shorter than captured baseline_offset).
    sb.init_codex_rollout(
        "rollout-2026-12-18T00-00-00-main.jsonl",
        CODEX_MAIN_SID,
        &sb.project_beta,
    );
    assert!(
        poll_until(Duration::from_secs(4), || {
            let doc: Value = serde_json::from_slice(
                &sb.run_manage(&["manage", "result", &trunc_id, "--json"], None)
                    .stdout,
            )
            .unwrap();
            doc["data"]["result_availability"] == "unmatched"
        }),
        "truncated Codex rollout must fail closed to unmatched"
    );
    let trunc_doc: Value = serde_json::from_slice(
        &sb.run_manage(&["manage", "result", &trunc_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert!(trunc_doc["data"]["auto_result"].is_null());
    assert_eq!(trunc_doc["data"]["answer"], "pending");
    assert!(
        sb.run_as(
            "w1:p2",
            &["reply", &trunc_id, "--json"],
            Some("Explicit reply after truncation"),
        )
        .status
        .success()
    );

    // 2. Corrupt complete middle line between `user_message` and `task_complete` -> `unmatched`!
    let send_corrupt = sb.run_manage(
        &[
            "manage",
            "send",
            "peer",
            "-s",
            "Corrupt Codex slice",
            "--json",
        ],
        Some("Check corrupt middle line"),
    );
    assert!(send_corrupt.status.success());
    let corrupt_id = serde_json::from_slice::<Value>(&send_corrupt.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:05:00.000Z","type":"event_msg","payload":{"type":"task_started","turn_id":"turn_corrupt"}}),
    );
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:05:01.000Z","type":"event_msg","payload":{"type":"user_message","message":format!("[pat&mat send {corrupt_id}] check")}}),
    );
    {
        let mut f = OpenOptions::new().append(true).open(&main_rollout).unwrap();
        writeln!(f, "{{corrupt_middle_json_line").unwrap();
        f.sync_all().unwrap();
    }
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:05:02.000Z","type":"response_item","payload":{"type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":"MUST_NOT_TRUST_CORRUPT_SLICE"}]}}),
    );
    sb.append_jsonl(
        &main_rollout,
        &json!({"timestamp":"2026-12-18T00:05:03.000Z","type":"event_msg","payload":{"type":"task_complete","turn_id":"turn_corrupt","last_agent_message":"MUST_NOT_TRUST_CORRUPT_SLICE"}}),
    );

    assert!(
        poll_until(Duration::from_secs(4), || {
            let doc: Value = serde_json::from_slice(
                &sb.run_manage(&["manage", "result", &corrupt_id, "--json"], None)
                    .stdout,
            )
            .unwrap();
            doc["data"]["result_availability"] == "unmatched"
        }),
        "corrupt complete middle line must fail closed to unmatched even when task_complete exists"
    );
    let corrupt_doc: Value = serde_json::from_slice(
        &sb.run_manage(&["manage", "result", &corrupt_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert!(corrupt_doc["data"]["auto_result"].is_null());
    assert_eq!(corrupt_doc["data"]["answer"], "pending");
    assert!(
        sb.run_as(
            "w1:p2",
            &["reply", &corrupt_id, "--json"],
            Some("Explicit reply after corrupt middle line"),
        )
        .status
        .success()
    );
    let after_reply: Value = serde_json::from_slice(
        &sb.run_manage(&["manage", "result", &corrupt_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(after_reply["data"]["answer"], "answered");
    assert_eq!(
        after_reply["data"]["reply"]["body"],
        "Explicit reply after corrupt middle line"
    );
}

// ---------------------------------------------------------------------------
// FIX-10.9 #2, #3, #4, #5: Generation-aware suppression & exact-generation CAS
// ---------------------------------------------------------------------------

#[test]
fn fix10_correction_not_suppressed_by_old_success_pull_and_notified_at_accurate() {
    // FIX-10.9 #3 + A/reply.rs fix:
    // 1. Auto-result (rev 1, `success`) commits while parent `w1:p1` has an unsent draft.
    //    Parent pulls `result` -> suppresses ONLY pending `success` (rev 1 -> `skipped`).
    // 2. Explicit differing reply arrives (`correction`, rev 2) while `w1:p1` STILL has a draft ->
    //    `notification == "pending"` and `discrepancy.notified_at` MUST stay `null` (never
    //    prematurely marked delivered!).
    // 3. Parent pulls `result` again -> `correction` MUST NOT be suppressed (stays `pending`)!
    // 4. Draft clears -> `correction` (`corrected=true`) delivers EXACTLY ONCE and ONLY THEN
    //    sets `discrepancy.notified_at`!
    let sb = Phase3Sandbox::new();
    let worker_rollout = sb.init_codex_rollout(
        "rollout-fix10-corr.jsonl",
        CODEX_WORKER_SID,
        &sb.project_alpha,
    );

    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            sb.project_alpha.to_str().unwrap(),
            "--full-name",
            "corr-worker",
            "--prompt",
            "Correction non-suppression test",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let ask_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Hold `w1:p1` with an unsent draft so auto-result `success` stays `pending`.
    sb.set_pane_screen(
        "w1:p1",
        "› parent typing draft while auto-result completes\n  ? for shortcuts\n",
    );
    sb.append_codex_turn_complete(
        &worker_rollout,
        "corr_t1",
        &format!("[pat&mat ask {ask_id}]"),
        None,
        "Initial auto summary v1",
    );
    assert!(
        poll_until(Duration::from_secs(4), || {
            let Ok(store) = Store::open_readonly(&sb.state_dir) else {
                return false;
            };
            store
                .get_ask_record(&ask_id)
                .ok()
                .flatten()
                .and_then(|r| r.task_meta)
                .is_some_and(|m| m.auto_result_saved_at.is_some())
        }),
        "auto-result rev 1 must commit"
    );
    assert_eq!(sb.deliveries_to("w1:p1").len(), 0);

    // Parent pulls old success rev 1 -> suppresses pending `success` (rev 1 -> `skipped`).
    let pull1: Value = serde_json::from_slice(
        &sb.run_as("w1:p1", &["result", &ask_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(pull1["data"]["notification"], "skipped");
    assert_eq!(pull1["data"]["notification_suppressed"], true);

    // Explicit differing reply commits rev 2 (`correction`) while draft is STILL active!
    let rep = sb.run_as(
        &child_pane,
        &["reply", &ask_id, "--json"],
        Some("Authoritative corrected answer v2"),
    );
    assert!(rep.status.success());
    let rep_doc: Value = serde_json::from_slice(&rep.stdout).unwrap();
    assert_eq!(rep_doc["data"]["result_source"], "explicit_reply_corrected");
    assert_eq!(rep_doc["data"]["notification"], "pending");
    assert_eq!(rep_doc["data"]["discrepancy"]["detected"], true);
    assert!(
        rep_doc["data"]["discrepancy"]["notified_at"].is_null(),
        "pending correction MUST NOT prematurely set discrepancy.notified_at: {rep_doc}"
    );
    assert_eq!(sb.deliveries_to("w1:p1").len(), 0);

    // Initiator pulls `result` while `correction` is pending -> MUST NOT suppress `correction`!
    let pull2: Value = serde_json::from_slice(
        &sb.run_as("w1:p1", &["result", &ask_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(
        pull2["data"]["notification"], "pending",
        "initiator pull MUST NOT suppress pending correction notification: {pull2}"
    );
    assert!(pull2["data"]["notification_suppressed"].is_null());
    assert!(pull2["data"]["discrepancy"]["notified_at"].is_null());

    // Clear draft -> correction delivers EXACTLY ONCE and sets `discrepancy.notified_at`!
    sb.clear_pane_screen("w1:p1");
    assert!(
        poll_until(Duration::from_secs(5), || sb.deliveries_to("w1:p1").len()
            == 1),
        "pending correction must deliver once draft clears"
    );
    thread::sleep(Duration::from_millis(220));
    let p1_delivs = sb.deliveries_to("w1:p1");
    assert_eq!(p1_delivs.len(), 1, "correction must deliver EXACTLY ONCE");
    let txt = p1_delivs[0]["text"].as_str().unwrap();
    assert!(
        txt.contains(&ask_id) && txt.contains("corrected=true"),
        "txt={txt}"
    );

    let after: Value = serde_json::from_slice(
        &sb.run_as("w1:p1", &["result", &ask_id, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(after["data"]["notification"], "delivered");
    assert!(
        after["data"]["discrepancy"]["notified_at"].is_i64(),
        "discrepancy.notified_at must be set once correction actually delivers: {after}"
    );
}

#[test]
fn fix10_generation_cas_prevents_old_auto_result_from_stealing_or_overwriting_correction() {
    // FIX-10.9 #4 & #5:
    // - #4: Auto-result A is paused strictly BEFORE CAS claim; explicit correction B arrives ->
    //       unblocked A cannot steal/claim B (0 deliveries of A, B delivers cleanly once draft clears).
    // - #5: Old auto-result A is already `claimed` (paused AFTER claim); explicit correction B arrives ->
    //       unblocked stale A receipt finishes ONLY `(ask_id, success, 1)` and CANNOT overwrite
    //       `(ask_id, correction, 2)` or `discrepancy.notified_at`; B still delivers once draft clears!
    let sb = Phase3Sandbox::new();
    let worker_rollout = sb.init_codex_rollout(
        "rollout-fix10-cas.jsonl",
        CODEX_WORKER_SID,
        &sb.project_alpha,
    );

    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            sb.project_alpha.to_str().unwrap(),
            "--full-name",
            "cas-worker",
            "--prompt",
            "CAS turn 1 before-claim race",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let ask_a = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // --- Scenario #4: Pause Auto-result A strictly BEFORE CAS claim ---
    let pre_gate = sb.state_dir.join("test_notif_pause_before_claim.gate");
    let pre_marker = sb.state_dir.join("test_notif_paused_before_claim.marker");
    fs::write(&pre_gate, format!("{ask_a}:success:1\n")).unwrap();

    sb.append_codex_turn_complete(
        &worker_rollout,
        "cas_t1",
        &format!("[pat&mat ask {ask_a}]"),
        None,
        "Auto A before claim",
    );
    assert!(
        poll_until(Duration::from_secs(5), || pre_marker.exists()),
        "auto-result A must reach pre-claim pause gate"
    );

    // Put unsent draft on `w1:p1` and commit explicit correction B while A is paused before claim.
    sb.set_pane_screen(
        "w1:p1",
        "› draft holding correction B1\n  ? for shortcuts\n",
    );
    let rep_a = sb.run_as(
        &child_pane,
        &["reply", &ask_a, "--json"],
        Some("Correction B1 overrides unstarted A"),
    );
    assert!(rep_a.status.success());
    let rep_a_doc: Value = serde_json::from_slice(&rep_a.stdout).unwrap();
    assert_eq!(rep_a_doc["data"]["notification"], "pending");
    assert!(rep_a_doc["data"]["discrepancy"]["notified_at"].is_null());

    // Release old A -> its exact-generation CAS `(ask_a, success, 1)` fails (superseded) and MUST NOT steal B1!
    fs::remove_file(&pre_gate).unwrap();
    thread::sleep(Duration::from_millis(320));
    assert_eq!(
        sb.deliveries_to("w1:p1")
            .iter()
            .filter(|d| d["text"].as_str().is_some_and(|t| t.contains(&ask_a)))
            .count(),
        0,
        "old A resumed before claim MUST NOT steal/claim correction B1"
    );
    let check_a: Value = serde_json::from_slice(
        &sb.run_as("w1:p1", &["result", &ask_a, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(check_a["data"]["notification"], "pending");
    assert!(check_a["data"]["discrepancy"]["notified_at"].is_null());

    // Clear draft -> correction B1 delivers EXACTLY ONCE!
    sb.clear_pane_screen("w1:p1");
    assert!(
        poll_until(Duration::from_secs(5), || {
            sb.deliveries_to("w1:p1")
                .iter()
                .filter(|d| d["text"].as_str().is_some_and(|t| t.contains(&ask_a)))
                .count()
                == 1
        }),
        "correction B1 must deliver once draft clears"
    );
    thread::sleep(Duration::from_millis(220));
    let a_delivs: Vec<Value> = sb
        .deliveries_to("w1:p1")
        .into_iter()
        .filter(|d| d["text"].as_str().is_some_and(|t| t.contains(&ask_a)))
        .collect();
    assert_eq!(a_delivs.len(), 1);
    assert!(
        a_delivs[0]["text"]
            .as_str()
            .unwrap()
            .contains("corrected=true"),
        "sole delivery for {ask_a} must be correction B1, got: {:?}",
        a_delivs[0]
    );

    // --- Scenario #5: Pause Old Auto-result A strictly AFTER CAS claim ---
    let ask_b_out = sb.run_as(
        "w1:p1",
        &["ask", "cas-worker", "--json"],
        Some("CAS turn 2 after-claim race"),
    );
    assert!(ask_b_out.status.success());
    let ask_b = serde_json::from_slice::<Value>(&ask_b_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let post_gate = sb.state_dir.join("test_notif_pause_after_claim.gate");
    let post_marker = sb.state_dir.join("test_notif_paused_after_claim.marker");
    fs::write(&post_gate, format!("{ask_b}:success:1\n")).unwrap();

    sb.append_codex_turn_complete(
        &worker_rollout,
        "cas_t2",
        &format!("[pat&mat ask {ask_b}]"),
        None,
        "Auto A already claimed",
    );
    assert!(
        poll_until(Duration::from_secs(5), || post_marker.exists()),
        "auto-result A2 must reach post-claim pause gate"
    );

    // Hold `w1:p1` with a draft and commit explicit correction B2 while A2 is `claimed` in flight!
    sb.set_pane_screen(
        "w1:p1",
        "› draft holding correction B2\n  ? for shortcuts\n",
    );
    let rep_b = sb.run_as(
        &child_pane,
        &["reply", &ask_b, "--json"],
        Some("Correction B2 after A2 claimed"),
    );
    assert!(rep_b.status.success());
    let rep_b_doc: Value = serde_json::from_slice(&rep_b.stdout).unwrap();
    assert_eq!(rep_b_doc["data"]["notification"], "pending");
    assert!(rep_b_doc["data"]["discrepancy"]["notified_at"].is_null());

    // Release stale claimed A2 -> A2 finishes its own row (`success`, rev 1) and MUST NOT overwrite B2!
    fs::remove_file(&post_gate).unwrap();
    assert!(
        poll_until(Duration::from_secs(5), || {
            sb.deliveries_to("w1:p1")
                .iter()
                .any(|d| d["text"].as_str().is_some_and(|t| t.contains(&ask_b)))
        }),
        "stale claimed A2 must finish sending"
    );
    thread::sleep(Duration::from_millis(320));

    // Verify stale A2 finished (`delivered`) while B2 (`correction`, rev 2) STILL stays `pending`!
    {
        let ro = Store::open_readonly(&sb.state_dir).unwrap();
        let a2_state: String = ro
            .connection()
            .query_row(
                "SELECT state FROM notification_jobs WHERE task_id = ?1 AND notification_kind = 'success' AND revision_seq = 1",
                [&ask_b],
                |r| r.get(0),
            )
            .unwrap();
        let b2_state: String = ro
            .connection()
            .query_row(
                "SELECT state FROM notification_jobs WHERE task_id = ?1 AND notification_kind = 'correction' AND revision_seq = 2",
                [&ask_b],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(a2_state, "delivered");
        assert_eq!(
            b2_state, "pending",
            "stale A2 receipt MUST NEVER overwrite correction B2!"
        );
    }
    let check_b: Value = serde_json::from_slice(
        &sb.run_as("w1:p1", &["result", &ask_b, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(
        check_b["data"]["notification"], "pending",
        "legacy/result notification projection MUST still reflect pending B2: {check_b}"
    );
    assert!(
        check_b["data"]["discrepancy"]["notified_at"].is_null(),
        "stale A2 receipt MUST NOT set discrepancy.notified_at: {check_b}"
    );

    // Clear draft -> correction B2 delivers cleanly!
    sb.clear_pane_screen("w1:p1");
    assert!(
        poll_until(Duration::from_secs(5), || {
            sb.deliveries_to("w1:p1").iter().any(|d| {
                d["text"]
                    .as_str()
                    .is_some_and(|t| t.contains(&ask_b) && t.contains("corrected=true"))
            })
        }),
        "correction B2 must deliver once draft clears"
    );
    let final_b: Value = serde_json::from_slice(
        &sb.run_as("w1:p1", &["result", &ask_b, "--json"], None)
            .stdout,
    )
    .unwrap();
    assert_eq!(final_b["data"]["notification"], "delivered");
    assert!(final_b["data"]["discrepancy"]["notified_at"].is_i64());
}
