//! End-to-end Rust daemon & CLI integration tests for Phase 3 Issue #44
//! (`[41] AGY 与 Claude 自动结果回收`; ADR 0007).
//!
//! Separately verifies BOTH Antigravity CLI (`agy 1.6.0` schema) AND Claude Code
//! (`claude 2.1.346` schema) without paid live LLM calls, using sanitized real-schema fixtures
//! in isolated temp directories (`ANTIGRAVITY_CLI_DATA_DIR`, `CLAUDE_CONFIG_DIR`, temp `HOME`):
//!
//! 1. `agy_management_dispatch_and_format_specific_failures`:
//!    - Explicit `ask` and management `ask_agent` NEVER auto-complete; explicit `reply` preserved.
//!    - Management `send_message` matches AGY `transcript_full.jsonl` by conversation ID,
//!      `input_marker`, turn boundary, and `baseline_offset`; excludes stale turns, adjacent
//!      same-directory conversations, nested subagent conversations (`nesting_depth > 0`), tool
//!      outputs (`GENERIC`), interim narration on `tool_calls`, and still-running delegations
//!      (`GENERIC` `RUNNING` before `SYSTEM_MESSAGE` wakeup).
//!    - Verifies clarification, no-output, failure (`ERROR_MESSAGE`), interrupt (`CANCELED`), real
//!      source (`agy_transcript_full_jsonl`), and elapsed time (`duration_ms` & `elapsed_ms`).
//!    - Verifies AGY format-specific failure samples (truncated `transcript.jsonl` without full
//!      counterpart, duplicate trailing `step_index`, schema/format drift, same-directory
//!      multi-instance ambiguity) -> `result_availability == "unmatched"` with explicit `reply` open.
//! 2. `agy_parent_child_continuous_turns_reconciliation_and_notifications`:
//!    - `spawn agy --prompt` (Turn 1) and continuous `ask <agy-child>` (Turns 2–5).
//!    - Early initiator wait/pull suppresses unstarted success notification; bystander queries
//!      (`manage list_tasks` / `manage result`) do NOT consume notifications; clarifications still
//!      notify; late corrections in BOTH arrival orders preserve discrepancy trace, keep explicit
//!      reply authoritative, and NEVER double-advance or affect Turn N+1.
//! 3. `claude_management_dispatch_and_format_specific_failures`:
//!    - Exact independent verification for Claude Code `projects/<encoded-cwd>/<session-id>.jsonl`:
//!      explicit `ask`/`ask_agent` preservation, management `send_message`, multi-line streaming
//!      `tool_use` + `end_turn` blocks, sidechain/subagent exclusion, still-running background
//!      delegation (`pendingBackgroundAgentCount > 0` until system wakeup), clarification,
//!      no-output, failure (`isApiErrorMessage`), interrupt (`[Request interrupted by user]`),
//!      real source (`claude_project_jsonl`) & `duration_ms` / `elapsed_ms`, plus Claude-specific
//!      failures (`stop_reason: "max_tokens"` truncation, duplicate trailing `end_turn`, format
//!      drift, same-directory multi-instance ambiguity) retaining explicit `reply`.
//! 4. `claude_parent_child_continuous_turns_reconciliation_and_notifications`:
//!    - Independent parent-child continuous turns (`spawn claude --prompt`, `ask <claude-child>`),
//!      early pull suppression, bystander non-consumption, clarification notification, and both
//!      late-correction arrival orders without double-advancing.

#![cfg(feature = "test-support")]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

const AGY_MAIN_SID: &str = "11111111-aaaa-4444-8888-111111111111";
const AGY_ADJ_SID: &str = "22222222-aaaa-4444-8888-222222222222";
const AGY_CHILD_SID: &str = "33333333-aaaa-4444-8888-333333333333";
const AGY_NESTED_SUB_SID: &str = "44444444-aaaa-4444-8888-444444444444";
const AGY_TRUNC_SID: &str = "55555555-aaaa-4444-8888-555555555555";
const AGY_DUP_SID: &str = "66666666-aaaa-4444-8888-666666666666";
const AGY_DRIFT_SID: &str = "77777777-aaaa-4444-8888-777777777777";

const CLAUDE_MAIN_SID: &str = "11111111-cccc-4444-8888-111111111111";
const CLAUDE_ADJ_SID: &str = "22222222-cccc-4444-8888-222222222222";
const CLAUDE_CHILD_SID: &str = "33333333-cccc-4444-8888-333333333333";
const CLAUDE_TRUNC_SID: &str = "55555555-cccc-4444-8888-555555555555";
const CLAUDE_DUP_SID: &str = "66666666-cccc-4444-8888-666666666666";
const CLAUDE_DRIFT_SID: &str = "77777777-cccc-4444-8888-777777777777";

struct Issue44Sandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    agy_data_dir: PathBuf,
    claude_config_dir: PathBuf,
    config_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
    herdr_sock: String,
    project_shared: PathBuf,
    _project_alt: PathBuf,
}

impl Issue44Sandbox {
    fn new<F>(build_agents: F) -> Self
    where
        F: FnOnce(&Path, &Path) -> Value,
    {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm44-")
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
        let agy_data_dir = root.path().join("agy-data");
        let claude_config_dir = root.path().join("claude-config");
        let config_dir = root.path().join("config");
        let mock_state = root.path().join("mock-state");
        let state_dir = root.path().join("daemon-state");
        let project_shared = root.path().join("proj-shared");
        let project_alt = root.path().join("proj-alt");
        for d in [
            &bin_dir,
            &home_dir,
            &agy_data_dir.join("brain"),
            &claude_config_dir.join("projects/-proj-shared"),
            &claude_config_dir.join("projects/-proj-alt"),
            &config_dir,
            &mock_state,
            &state_dir,
            &project_shared,
            &project_alt,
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
        let initial_agents = build_agents(&project_shared, &project_alt);
        fs::write(
            mock_state.join("agents.json"),
            json!({ "result": { "agents": initial_agents } }).to_string(),
        )
        .unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        let sb = Issue44Sandbox {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            agy_data_dir,
            claude_config_dir,
            config_dir,
            mock_state,
            state_dir,
            socket_path,
            herdr_sock,
            project_shared,
            _project_alt: project_alt,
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

if [ "${1:-}" = "--socket" ]; then
  shift 2
fi

if [ "${1:-}" = "session" ] && [ "${2:-}" = "list" ]; then
  cat "$state/sessions.json"
  exit 0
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
        if [ "$kind" = "agy" ]; then
          sid="33333333-aaaa-4444-8888-333333333333"
          if [ -f "$state/next_agy_sid.txt" ]; then
            sid=$(cat "$state/next_agy_sid.txt")
            rm -f "$state/next_agy_sid.txt"
          fi
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg cwd "$cwd" --arg sid "$sid" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:$cwd, tab_id:$tab, terminal_id:("term_"+$p), state_change_seq:1, agent_session:{agent:"antigravity_cli", kind:"id", source:"herdr:antigravity_cli", value:$sid}, tokens:{name:$n, short:$n}}]' \
            "$state/agents.json" >"$tmp"
        elif [ "$kind" = "claude" ]; then
          sid="33333333-cccc-4444-8888-333333333333"
          if [ -f "$state/next_claude_sid.txt" ]; then
            sid=$(cat "$state/next_claude_sid.txt")
            rm -f "$state/next_claude_sid.txt"
          fi
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg cwd "$cwd" --arg sid "$sid" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:$cwd, tab_id:$tab, terminal_id:("term_"+$p), state_change_seq:1, agent_session:{agent:"claude", kind:"id", source:"herdr:claude", value:$sid}, tokens:{name:$n, short:$n}}]' \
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
        pane="w1:p$((80 + seq))"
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
        c.env("ANTIGRAVITY_CLI_DATA_DIR", &self.agy_data_dir);
        c.env("CLAUDE_CONFIG_DIR", &self.claude_config_dir);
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
        let path = self.mock_state.join("agents.json");
        let raw = fs::read_to_string(&path).unwrap();
        let mut doc: Value = serde_json::from_str(&raw).unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == pane {
                a["agent_status"] = Value::String(status.to_string());
            }
        }
        fs::write(&path, doc.to_string()).unwrap();
    }

    fn deliveries(&self) -> Vec<Value> {
        let path = self.mock_state.join("deliveries.jsonl");
        let Ok(raw) = fs::read_to_string(&path) else {
            return Vec::new();
        };
        raw.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect()
    }

    fn count_deliveries_to(&self, pane: &str, needle: &str) -> usize {
        self.deliveries()
            .into_iter()
            .filter(|d| {
                d["pane"].as_str() == Some(pane)
                    && d["text"].as_str().is_some_and(|t| t.contains(needle))
            })
            .count()
    }

    fn append_jsonl(&self, path: &Path, val: &Value) {
        self.append_jsonl_batch(path, std::slice::from_ref(val));
    }

    fn append_jsonl_batch(&self, path: &Path, vals: &[Value]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut buf = String::new();
        for v in vals {
            buf.push_str(&v.to_string());
            buf.push('\n');
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        f.write_all(buf.as_bytes()).unwrap();
        f.sync_all().unwrap();
    }

    fn agy_transcript_full_path(&self, conv_id: &str) -> PathBuf {
        self.agy_data_dir
            .join("brain")
            .join(conv_id)
            .join(".system_generated")
            .join("logs")
            .join("transcript_full.jsonl")
    }

    fn agy_transcript_compact_path(&self, conv_id: &str) -> PathBuf {
        self.agy_data_dir
            .join("brain")
            .join(conv_id)
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl")
    }

    fn claude_session_path(&self, proj_slug: &str, sid: &str) -> PathBuf {
        self.claude_config_dir
            .join("projects")
            .join(proj_slug)
            .join(format!("{sid}.jsonl"))
    }
}

impl Drop for Issue44Sandbox {
    fn drop(&mut self) {
        let _ = self.run_manage(&["daemon", "stop"], None);
    }
}

fn json_out(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}):\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn poll_until<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(60));
    }
    pred()
}

// ===========================================================================
// 1. AGY: Management dispatch, outcomes, real source/elapsed, & failure samples
// ===========================================================================

#[test]
fn agy_management_dispatch_and_format_specific_failures() {
    let sb = Issue44Sandbox::new(|shared, _| {
        let shared_cwd = shared.display().to_string();
        json!([
            {
                "pane_id": "w1:p1",
                "name": "lead",
                "agent": "claude",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t1",
                "terminal_id": "term-lead",
                "state_change_seq": 1,
                "agent_session": {"agent": "claude", "kind": "id", "source": "herdr:claude", "value": "99999999-cccc-4444-8888-999999999999"},
                "tokens": {"name": "lead", "short": "Lead", "role": "coord"}
            },
            {
                "pane_id": "w1:p2",
                "name": "agy-main",
                "agent": "agy",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t2",
                "terminal_id": "term-agy-main",
                "state_change_seq": 1,
                "agent_session": {"agent": "antigravity_cli", "kind": "id", "source": "herdr:antigravity_cli", "value": AGY_MAIN_SID},
                "tokens": {"name": "agy-main", "short": "AGY", "role": "impl"}
            },
            {
                "pane_id": "w1:p3",
                "name": "agy-trunc",
                "agent": "agy",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t3",
                "terminal_id": "term-agy-trunc",
                "state_change_seq": 1,
                "agent_session": {"agent": "antigravity_cli", "kind": "id", "source": "herdr:antigravity_cli", "value": AGY_TRUNC_SID},
                "tokens": {"name": "agy-trunc", "short": "Trunc"}
            },
            {
                "pane_id": "w1:p4",
                "name": "agy-dup",
                "agent": "agy",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t4",
                "terminal_id": "term-agy-dup",
                "state_change_seq": 1,
                "agent_session": {"agent": "antigravity_cli", "kind": "id", "source": "herdr:antigravity_cli", "value": AGY_DUP_SID},
                "tokens": {"name": "agy-dup", "short": "Dup"}
            },
            {
                "pane_id": "w1:p5",
                "name": "agy-drift",
                "agent": "agy",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t5",
                "terminal_id": "term-agy-drift",
                "state_change_seq": 1,
                "agent_session": {"agent": "antigravity_cli", "kind": "id", "source": "herdr:antigravity_cli", "value": AGY_DRIFT_SID},
                "tokens": {"name": "agy-drift", "short": "Drift"}
            },
            // Two unverified AGY instances in the SAME directory (terminal_id only, no agent_session)
            {
                "pane_id": "w1:p6",
                "name": "agy-ambig-a",
                "agent": "agy",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t6",
                "terminal_id": "term-agy-ambig-a",
                "state_change_seq": 1,
                "agent_session": null,
                "tokens": {"name": "agy-ambig-a", "short": "AmbA"}
            },
            {
                "pane_id": "w1:p7",
                "name": "agy-ambig-b",
                "agent": "agy",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t7",
                "terminal_id": "term-agy-ambig-b",
                "state_change_seq": 1,
                "agent_session": null,
                "tokens": {"name": "agy-ambig-b", "short": "AmbB"}
            }
        ])
    });

    // Seed stale prior Turn 0 on `agy-main`, plus an adjacent AGY conversation in the SAME dir!
    let main_log = sb.agy_transcript_full_path(AGY_MAIN_SID);
    sb.append_jsonl(
        &main_log,
        &json!({"step_index":0,"type":"USER_INPUT","status":"DONE","source":"USER_EXPLICIT","created_at":"2026-12-18T00:00:00.000Z","content":"stale turn 0"}),
    );
    sb.append_jsonl(
        &main_log,
        &json!({"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","source":"MODEL","created_at":"2026-12-18T00:00:02.000Z","content":"STALE_AGY_TURN_0_MUST_NEVER_MATCH"}),
    );
    let adj_log = sb.agy_transcript_full_path(AGY_ADJ_SID);
    let nested_log = sb.agy_transcript_full_path(AGY_NESTED_SUB_SID);

    // 1. Explicit peer `ask` AND management `ask_agent` NEVER auto-complete from AGY transcripts!
    let peer_ask = sb.run_as(
        "w1:p1",
        &["ask", "agy-main", "--json"],
        Some("peer explicit"),
    );
    assert!(peer_ask.status.success());
    let peer_ask_id = json_out(&peer_ask)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mgmt_ask = sb.run_manage(
        &["manage", "ask", "agy-main", "--json"],
        Some("mgmt explicit"),
    );
    assert!(mgmt_ask.status.success());
    let mgmt_ask_id = json_out(&mgmt_ask)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.append_jsonl(
        &main_log,
        &json!({"step_index":2,"type":"USER_INPUT","status":"DONE","source":"USER_EXPLICIT","created_at":"2026-12-18T00:01:00.000Z","content":format!("[pat&mat ask {peer_ask_id}] peer explicit")}),
    );
    sb.append_jsonl(
        &main_log,
        &json!({"step_index":3,"type":"PLANNER_RESPONSE","status":"DONE","source":"MODEL","created_at":"2026-12-18T00:01:01.000Z","content":"MUST_NOT_AUTO_COMPLETE_PEER_ASK"}),
    );
    sb.append_jsonl(
        &main_log,
        &json!({"step_index":4,"type":"USER_INPUT","status":"DONE","source":"USER_EXPLICIT","created_at":"2026-12-18T00:01:02.000Z","content":format!("[pat&mat ask {mgmt_ask_id}] mgmt explicit")}),
    );
    sb.append_jsonl(
        &main_log,
        &json!({"step_index":5,"type":"PLANNER_RESPONSE","status":"DONE","source":"MODEL","created_at":"2026-12-18T00:01:03.000Z","content":"MUST_NOT_AUTO_COMPLETE_MGMT_ASK"}),
    );
    thread::sleep(Duration::from_millis(180));

    let p_res = json_out(&sb.run_as("w1:p1", &["result", &peer_ask_id, "--json"], None));
    assert_eq!(p_res["data"]["answer"], "pending");
    assert_eq!(p_res["data"]["result_mode"], "explicit_reply");
    assert!(p_res["data"]["auto_result"].is_null());

    let m_res = json_out(&sb.run_manage(&["manage", "result", &mgmt_ask_id, "--json"], None));
    assert_eq!(m_res["data"]["answer"], "pending");
    assert_eq!(m_res["data"]["result_mode"], "explicit_reply");
    assert!(m_res["data"]["auto_result"].is_null());

    // Explicit `patmat reply` still works cleanly on both!
    assert!(
        sb.run_as(
            "w1:p2",
            &["reply", &peer_ask_id, "--json"],
            Some("AGY_EXPLICIT_PEER_OK")
        )
        .status
        .success()
    );
    assert!(
        sb.run_as(
            "w1:p2",
            &["reply", &mgmt_ask_id, "--json"],
            Some("AGY_EXPLICIT_MGMT_OK")
        )
        .status
        .success()
    );

    // 2. Management `send_message` to AGY: excludes adjacent same-dir convo, nested subagent,
    //    tool narration, GENERIC output, and still-running delegation until wakeup + final text!
    let s1 = sb.run_manage(
        &[
            "manage",
            "send",
            "agy-main",
            "-s",
            "AGY real send",
            "--json",
        ],
        Some("Run delegated check"),
    );
    assert!(s1.status.success());
    let s1_id = json_out(&s1)["data"]["id"].as_str().unwrap().to_string();

    // Write exact marker into ADJACENT and NESTED SUBAGENT transcripts -> MUST NOT match!
    for other_log in [&adj_log, &nested_log] {
        sb.append_jsonl(
            other_log,
            &json!({"step_index":0,"type":"USER_INPUT","status":"DONE","source":"USER_EXPLICIT","created_at":"2026-12-18T00:02:00.000Z","content":format!("[pat&mat send {s1_id}]")}),
        );
        sb.append_jsonl(
            other_log,
            &json!({"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","source":"MODEL","created_at":"2026-12-18T00:02:01.000Z","content":"WRONG_OTHER_CONVO_OUTPUT"}),
        );
    }
    thread::sleep(Duration::from_millis(160));
    let p_adj = json_out(&sb.run_manage(&["manage", "result", &s1_id, "--json"], None));
    assert_eq!(p_adj["data"]["answer"], "pending");

    // Append real turn: USER_INPUT + tool call with narration + GENERIC RUNNING delegation + interim waiting text!
    sb.append_jsonl(
        &main_log,
        &json!({"step_index":6,"type":"USER_INPUT","status":"DONE","source":"USER_EXPLICIT","created_at":"2026-12-18T00:02:10.000Z","content":format!("[pat&mat send {s1_id}] Run delegated check")}),
    );
    sb.append_jsonl(
        &main_log,
        &json!({"step_index":7,"type":"PLANNER_RESPONSE","status":"DONE","source":"MODEL","created_at":"2026-12-18T00:02:11.000Z","thinking":"calling subagent","content":"Interim narration before delegation","tool_calls":[{"name":"invoke_subagent","args":{"task":"verify"}}]}),
    );
    sb.append_jsonl(
        &main_log,
        &json!({"step_index":8,"type":"GENERIC","status":"RUNNING","source":"MODEL","created_at":"2026-12-18T00:02:11.500Z","content":"subagent running"}),
    );
    sb.append_jsonl(
        &main_log,
        &json!({"step_index":9,"type":"PLANNER_RESPONSE","status":"DONE","source":"MODEL","created_at":"2026-12-18T00:02:12.000Z","content":"Waiting for subagent completion..."}),
    );
    thread::sleep(Duration::from_millis(180));
    let p_running = json_out(&sb.run_manage(&["manage", "result", &s1_id, "--json"], None));
    assert_eq!(
        p_running["data"]["answer"], "pending",
        "still-running AGY delegation MUST NOT finish early"
    );

    // Delegation finishes (`SYSTEM_MESSAGE`) + true final tool-free `PLANNER_RESPONSE`!
    sb.append_jsonl(
        &main_log,
        &json!({"step_index":10,"type":"SYSTEM_MESSAGE","status":"DONE","source":"SYSTEM","created_at":"2026-12-18T00:02:14.000Z","content":"subagent done"}),
    );
    sb.append_jsonl(
        &main_log,
        &json!({"step_index":11,"type":"PLANNER_RESPONSE","status":"DONE","source":"MODEL","created_at":"2026-12-18T00:02:15.350Z","content":"VERIFIED_AGY_FINAL_OUTPUT"}),
    );

    let r1_out = sb.run_manage(&["manage", "result", &s1_id, "--wait", "5", "--json"], None);
    assert!(r1_out.status.success());
    let r1 = json_out(&r1_out);
    assert_eq!(r1["data"]["answer"], "answered");
    assert_eq!(r1["data"]["acceptance"], "unverified");
    assert_eq!(r1["data"]["result_source"], "auto_transcript");
    assert_eq!(r1["data"]["result_availability"], "available");
    assert_eq!(
        r1["data"]["auto_result"]["body"],
        "VERIFIED_AGY_FINAL_OUTPUT"
    );
    assert_eq!(
        r1["data"]["auto_result"]["source"],
        "agy_transcript_full_jsonl"
    );
    assert_eq!(r1["data"]["auto_result"]["session_id"], AGY_MAIN_SID);
    assert_eq!(r1["data"]["auto_result"]["duration_ms"], 5350);
    assert!(r1["data"]["elapsed_ms"].as_i64().unwrap_or(-1) >= 0);

    // Also verify human text output reports real source & elapsed time!
    let r1_text_out = sb.run_manage(&["manage", "result", &s1_id], None);
    assert!(r1_text_out.status.success());
    let r1_text = String::from_utf8_lossy(&r1_text_out.stdout);
    assert!(
        r1_text.contains("transcript_source: agy_transcript_full_jsonl"),
        "text={r1_text}"
    );
    assert!(r1_text.contains("turn_duration_ms: 5350"), "text={r1_text}");
    assert!(r1_text.contains("elapsed_ms:"), "text={r1_text}");

    // 3. Clarification, NoOutput, Failed, Interrupted for AGY
    let s_clar_id = json_out(
        &sb.run_manage(&["manage", "send", "agy-main", "--json"], Some("Clarify")),
    )["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(&main_log, &json!({"step_index":12,"type":"USER_INPUT","status":"DONE","created_at":"2026-12-18T00:03:00.000Z","content":format!("[pat&mat send {s_clar_id}] Clarify")}));
    sb.append_jsonl(&main_log, &json!({"step_index":13,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-18T00:03:01.200Z","content":"Before I proceed, which cluster should I target?"}));
    let r_clar = json_out(&sb.run_manage(
        &["manage", "result", &s_clar_id, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(r_clar["data"]["result_availability"], "clarification");
    assert_eq!(r_clar["data"]["result_status"], "clarification");
    assert_eq!(
        r_clar["data"]["auto_result"]["source"],
        "agy_transcript_full_jsonl"
    );
    assert_eq!(r_clar["data"]["auto_result"]["duration_ms"], 1200);

    let s_no_id =
        json_out(&sb.run_manage(&["manage", "send", "agy-main", "--json"], Some("Silent")))["data"]
            ["id"]
            .as_str()
            .unwrap()
            .to_string();
    sb.append_jsonl(&main_log, &json!({"step_index":14,"type":"USER_INPUT","status":"DONE","created_at":"2026-12-18T00:03:10.000Z","content":format!("[pat&mat send {s_no_id}] Silent")}));
    sb.append_jsonl(&main_log, &json!({"step_index":15,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-18T00:03:10.800Z","thinking":"done silently","content":""}));
    let r_no_out = sb.run_manage(
        &["manage", "result", &s_no_id, "--wait", "5", "--json"],
        None,
    );
    assert_eq!(r_no_out.status.code(), Some(14));
    let r_no = json_out(&r_no_out);
    assert_eq!(r_no["data"]["result_availability"], "no_output");
    assert!(
        r_no["data"]["completed_at"].is_null(),
        "AGY NoOutput must leave completed_at null: {r_no}"
    );
    assert!(
        r_no["error"]["message"]
            .as_str()
            .unwrap()
            .contains("AGY turn")
    );
    assert!(
        sb.run_as(
            "w1:p2",
            &["reply", &s_no_id, "--json"],
            Some("AGY_FALLBACK_AFTER_NO_OUTPUT")
        )
        .status
        .success()
    );
    let r_no_after = json_out(&sb.run_manage(&["manage", "result", &s_no_id, "--json"], None));
    assert!(
        r_no_after["data"]["completed_at"].is_i64(),
        "explicit reply after AGY NoOutput must set completed_at: {r_no_after}"
    );

    let s_fail_id = json_out(
        &sb.run_manage(&["manage", "send", "agy-main", "--json"], Some("Fail")),
    )["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(&main_log, &json!({"step_index":16,"type":"USER_INPUT","status":"DONE","created_at":"2026-12-18T00:03:20.000Z","content":format!("[pat&mat send {s_fail_id}] Fail")}));
    sb.append_jsonl(&main_log, &json!({"step_index":17,"type":"ERROR_MESSAGE","status":"DONE","created_at":"2026-12-18T00:03:21.000Z","error":"upstream quota exhausted"}));
    let r_fail_out = sb.run_manage(
        &["manage", "result", &s_fail_id, "--wait", "5", "--json"],
        None,
    );
    assert_eq!(r_fail_out.status.code(), Some(14));
    let r_fail = json_out(&r_fail_out);
    assert_eq!(r_fail["data"]["result_availability"], "failed");
    assert_eq!(r_fail["data"]["result_status"], "failed");

    let s_int_id =
        json_out(&sb.run_manage(&["manage", "send", "agy-main", "--json"], Some("Cancel")))["data"]
            ["id"]
            .as_str()
            .unwrap()
            .to_string();
    sb.append_jsonl(&main_log, &json!({"step_index":18,"type":"USER_INPUT","status":"DONE","created_at":"2026-12-18T00:03:30.000Z","content":format!("[pat&mat send {s_int_id}] Cancel")}));
    sb.append_jsonl(&main_log, &json!({"step_index":19,"type":"PLANNER_RESPONSE","status":"CANCELED","created_at":"2026-12-18T00:03:30.900Z","thinking":"canceled by user"}));
    let r_int_out = sb.run_manage(
        &["manage", "result", &s_int_id, "--wait", "5", "--json"],
        None,
    );
    assert_eq!(r_int_out.status.code(), Some(14));
    let r_int = json_out(&r_int_out);
    assert_eq!(r_int["error"]["code"], "interrupted");
    assert_eq!(r_int["data"]["result_availability"], "interrupted");

    // 4. AGY format-specific failure samples -> `unmatched` + explicit reply preserved!
    // 4a. Truncated compact `transcript.jsonl` (`truncated_fields: ["content"]`) with NO full sibling
    let s_tr_id =
        json_out(&sb.run_manage(&["manage", "send", "agy-trunc", "--json"], Some("Trunc")))["data"]
            ["id"]
            .as_str()
            .unwrap()
            .to_string();
    let trunc_compact = sb.agy_transcript_compact_path(AGY_TRUNC_SID);
    sb.append_jsonl_batch(
        &trunc_compact,
        &[
            json!({"step_index":0,"type":"USER_INPUT","status":"DONE","content":format!("[pat&mat send {s_tr_id}] Trunc")}),
            json!({"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","content":"truncated summary...","truncated_fields":["content"]}),
        ],
    );
    assert!(poll_until(Duration::from_secs(3), || {
        json_out(&sb.run_manage(&["manage", "result", &s_tr_id, "--json"], None))["data"]["result_availability"]
            == "unmatched"
    }));
    assert!(
        sb.run_as(
            "w1:p3",
            &["reply", &s_tr_id, "--json"],
            Some("EXPLICIT_AFTER_AGY_TRUNCATED")
        )
        .status
        .success()
    );

    // 4b. Duplicate trailing step_index
    let s_dup_id = json_out(&sb.run_manage(&["manage", "send", "agy-dup", "--json"], Some("Dup")))
        ["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let dup_log = sb.agy_transcript_full_path(AGY_DUP_SID);
    sb.append_jsonl_batch(
        &dup_log,
        &[
            json!({"step_index":0,"type":"USER_INPUT","status":"DONE","content":format!("[pat&mat send {s_dup_id}] Dup")}),
            json!({"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","content":"First"}),
            json!({"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","content":"Duplicate trailing"}),
        ],
    );
    assert!(poll_until(Duration::from_secs(3), || {
        json_out(&sb.run_manage(&["manage", "result", &s_dup_id, "--json"], None))["data"]["result_availability"]
            == "unmatched"
    }));
    assert!(
        sb.run_as(
            "w1:p4",
            &["reply", &s_dup_id, "--json"],
            Some("EXPLICIT_AFTER_AGY_DUP")
        )
        .status
        .success()
    );

    // 4c. Format drift (non-string content object)
    let s_dr_id =
        json_out(&sb.run_manage(&["manage", "send", "agy-drift", "--json"], Some("Drift")))["data"]
            ["id"]
            .as_str()
            .unwrap()
            .to_string();
    let drift_log = sb.agy_transcript_full_path(AGY_DRIFT_SID);
    sb.append_jsonl_batch(
        &drift_log,
        &[
            json!({"step_index":0,"type":"USER_INPUT","status":"DONE","content":format!("[pat&mat send {s_dr_id}] Drift")}),
            json!({"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","content":{"v2_blocks":["drifted"]}}),
        ],
    );
    assert!(poll_until(Duration::from_secs(3), || {
        json_out(&sb.run_manage(&["manage", "result", &s_dr_id, "--json"], None))["data"]["result_availability"]
            == "unmatched"
    }));
    assert!(
        sb.run_as(
            "w1:p5",
            &["reply", &s_dr_id, "--json"],
            Some("EXPLICIT_AFTER_AGY_DRIFT")
        )
        .status
        .success()
    );

    // 4d. Same-directory multi-instance ambiguity (both `agy-ambig-a` and `agy-ambig-b` are live
    //     unverified AGY instances in `shared_cwd` without `agent_session` UUIDs!).
    //     First discover both via `manage who` so both live instances exist in the daemon store.
    assert!(
        sb.run_manage(&["manage", "who", "--json"], None)
            .status
            .success()
    );
    let s_amb_id = json_out(&sb.run_manage(
        &["manage", "send", "agy-ambig-a", "--json"],
        Some("Ambiguous"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let amb_log = sb.agy_transcript_full_path("88888888-aaaa-4444-8888-888888888888");
    sb.append_jsonl_batch(
        &amb_log,
        &[
            json!({"step_index":0,"type":"USER_INPUT","status":"DONE","content":format!("[pat&mat send {s_amb_id}] Ambiguous")}),
            json!({"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","content":"MUST_NOT_MATCH_AMBIGUOUS_DIR"}),
        ],
    );
    assert!(poll_until(Duration::from_secs(3), || {
        json_out(&sb.run_manage(&["manage", "result", &s_amb_id, "--json"], None))["data"]["result_availability"]
            == "unmatched"
    }));
    let amb_doc = json_out(&sb.run_manage(&["manage", "result", &s_amb_id, "--json"], None));
    assert_eq!(amb_doc["data"]["answer"], "pending");
    assert!(
        sb.run_as(
            "w1:p6",
            &["reply", &s_amb_id, "--json"],
            Some("EXPLICIT_AFTER_AGY_AMBIGUOUS")
        )
        .status
        .success()
    );
}

// ===========================================================================
// 2. AGY: Parent-child continuous turns, early pull suppression, bystander
//    non-consumption, & late correction (both arrival orders, no double-advance)
// ===========================================================================

#[test]
fn agy_parent_child_continuous_turns_reconciliation_and_notifications() {
    let sb = Issue44Sandbox::new(|shared, _| {
        let shared_cwd = shared.display().to_string();
        json!([
            {
                "pane_id": "w1:p1",
                "name": "parent",
                "agent": "claude",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t1",
                "terminal_id": "term-parent",
                "state_change_seq": 1,
                "agent_session": {"agent": "claude", "kind": "id", "source": "herdr:claude", "value": "99999999-cccc-4444-8888-111111111111"},
                "tokens": {"name": "parent", "short": "Parent", "role": "lead"}
            }
        ])
    });
    let shared_cwd = sb.project_shared.display().to_string();

    let child_log = sb.agy_transcript_full_path(AGY_CHILD_SID);

    // Turn 1: `spawn agy --prompt` + early initiator wait suppresses unstarted success notification!
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "agy",
            "--cwd",
            &shared_cwd,
            "--full-name",
            "agy-child",
            "--prompt",
            "AGY Turn 1 initial task",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "spawn agy failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc = json_out(&sp);
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let t1_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.append_jsonl(&child_log, &json!({"step_index":0,"type":"USER_INPUT","status":"DONE","created_at":"2026-12-18T01:00:00.000Z","content":format!("[pat&mat ask {t1_id}] AGY Turn 1 initial task")}));
    sb.append_jsonl(&child_log, &json!({"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-18T01:00:01.750Z","content":"AGY_TURN1_SUCCESS"}));

    // Parent actively pulls/waits -> suppresses pending success notification!
    let t1_res = json_out(&sb.run_as("w1:p1", &["result", &t1_id, "--wait", "5", "--json"], None));
    assert_eq!(t1_res["data"]["turn"], 1);
    assert_eq!(t1_res["data"]["turn_state"], "closed");
    assert_eq!(t1_res["data"]["terminal_outcome"], "answered");
    assert_eq!(t1_res["data"]["result_source"], "auto_transcript");
    assert_eq!(
        t1_res["data"]["auto_result"]["source"],
        "agy_transcript_full_jsonl"
    );
    assert_eq!(t1_res["data"]["auto_result"]["body"], "AGY_TURN1_SUCCESS");
    assert_eq!(t1_res["data"]["auto_result"]["duration_ms"], 1750);
    assert_eq!(t1_res["data"]["notification_suppressed"], true);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        sb.count_deliveries_to("w1:p1", &t1_id),
        0,
        "early initiator pull must suppress unstarted success notification"
    );

    // Turn 2: `ask agy-child` — bystander (`manage tasks` + `manage result`) queries FIRST and
    // MUST NOT consume parent's auto-result notification!
    sb.set_agent_status(&child_pane, "idle");
    let t2_ask = sb.run_as("w1:p1", &["ask", "agy-child", "--json"], Some("AGY Turn 2"));
    assert!(t2_ask.status.success());
    let t2_id = json_out(&t2_ask)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.append_jsonl(&child_log, &json!({"step_index":2,"type":"USER_INPUT","status":"DONE","created_at":"2026-12-18T01:01:00.000Z","content":format!("[pat&mat ask {t2_id}] AGY Turn 2")}));
    sb.append_jsonl(&child_log, &json!({"step_index":3,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-18T01:01:01.000Z","content":"AGY_TURN2_BYSTANDER_CHECK"}));

    // Bystander queries via `manage tasks` and `manage result`!
    let _ = sb.run_manage(&["manage", "tasks", "--json"], None);
    let bystander =
        json_out(&sb.run_manage(&["manage", "result", &t2_id, "--wait", "5", "--json"], None));
    assert_eq!(
        bystander["data"]["auto_result"]["body"],
        "AGY_TURN2_BYSTANDER_CHECK"
    );
    assert!(bystander["data"]["notification_suppressed"].is_null());

    // Parent MUST still receive the notification envelope!
    assert!(
        poll_until(Duration::from_secs(4), || sb
            .count_deliveries_to("w1:p1", &t2_id)
            == 1),
        "bystander query must NEVER consume original initiator notification"
    );

    // Turn 3: Clarification closes Turn 3 (allowing Turn 4) and notifies initiator even if pulled.
    let t3_ask = sb.run_as("w1:p1", &["ask", "agy-child", "--json"], Some("AGY Turn 3"));
    assert!(t3_ask.status.success());
    let t3_id = json_out(&t3_ask)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(&child_log, &json!({"step_index":4,"type":"USER_INPUT","status":"DONE","created_at":"2026-12-18T01:02:00.000Z","content":format!("[pat&mat ask {t3_id}] AGY Turn 3")}));
    sb.append_jsonl(&child_log, &json!({"step_index":5,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-18T01:02:01.000Z","content":"Could you clarify which config file to edit?"}));

    let t3_res = json_out(&sb.run_as("w1:p1", &["result", &t3_id, "--wait", "5", "--json"], None));
    assert_eq!(t3_res["data"]["turn"], 3);
    assert_eq!(t3_res["data"]["turn_state"], "closed");
    assert_eq!(t3_res["data"]["result_availability"], "clarification");
    assert!(
        poll_until(Duration::from_secs(4), || sb
            .count_deliveries_to("w1:p1", &t3_id)
            == 1),
        "clarification notification must still be delivered to original initiator"
    );

    // Turn 4: Auto-result closes Turn 4 -> parent starts Turn 5 -> late explicit correction on Turn 4
    // supersedes Turn 4, notifies correction, and NEVER double-advances or harms Turn 5!
    let t4_ask = sb.run_as("w1:p1", &["ask", "agy-child", "--json"], Some("AGY Turn 4"));
    assert!(t4_ask.status.success());
    let t4_id = json_out(&t4_ask)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(&child_log, &json!({"step_index":6,"type":"USER_INPUT","status":"DONE","created_at":"2026-12-18T01:03:00.000Z","content":format!("[pat&mat ask {t4_id}] AGY Turn 4")}));
    sb.append_jsonl(&child_log, &json!({"step_index":7,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-18T01:03:01.000Z","content":"AGY_DRAFT_AUTO_4"}));
    let t4_auto = json_out(&sb.run_as("w1:p1", &["result", &t4_id, "--wait", "5", "--json"], None));
    assert_eq!(t4_auto["data"]["turn"], 4);
    assert_eq!(t4_auto["data"]["turn_state"], "closed");

    // Start Turn 5 BEFORE late explicit correction arrives on Turn 4!
    let t5_ask = sb.run_as("w1:p1", &["ask", "agy-child", "--json"], Some("AGY Turn 5"));
    assert!(t5_ask.status.success());
    let t5_doc = json_out(&t5_ask);
    assert_eq!(t5_doc["data"]["turn"], 5);
    let t5_id = t5_doc["data"]["id"].as_str().unwrap().to_string();
    sb.set_agent_status(&child_pane, "working");

    // Late explicit correction on Turn 4!
    let corr = sb.run_as(
        &child_pane,
        &["reply", &t4_id, "--json"],
        Some("AGY_CORRECTED_EXPLICIT_4"),
    );
    assert!(corr.status.success());
    let t4_after = json_out(&sb.run_as("w1:p1", &["result", &t4_id, "--json"], None));
    assert_eq!(
        t4_after["data"]["result_source"],
        "explicit_reply_corrected"
    );
    assert_eq!(
        t4_after["data"]["reply"]["body"],
        "AGY_CORRECTED_EXPLICIT_4"
    );
    assert_eq!(t4_after["data"]["auto_result"]["body"], "AGY_DRAFT_AUTO_4");
    assert_eq!(t4_after["data"]["discrepancy"]["detected"], true);
    assert_eq!(
        t4_after["data"]["discrepancy"]["revisions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(poll_until(Duration::from_secs(4), || sb
        .count_deliveries_to("w1:p1", &t4_id)
        == 1));

    // Turn 5 MUST still be open (never double-advanced or corrupted by Turn 4's late correction!).
    let t5_mid = json_out(&sb.run_as("w1:p1", &["result", &t5_id, "--json"], None));
    assert_eq!(t5_mid["data"]["turn"], 5);
    assert_eq!(t5_mid["data"]["turn_state"], "active");

    // Reverse arrival order on Turn 5: explicit reply FIRST, then differing AGY transcript line!
    assert!(
        sb.run_as(
            &child_pane,
            &["reply", &t5_id, "--json"],
            Some("AGY_EXPLICIT_FIRST_5")
        )
        .status
        .success()
    );
    sb.append_jsonl(&child_log, &json!({"step_index":8,"type":"USER_INPUT","status":"DONE","created_at":"2026-12-18T01:04:00.000Z","content":format!("[pat&mat ask {t5_id}] AGY Turn 5")}));
    sb.append_jsonl(&child_log, &json!({"step_index":9,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-18T01:04:01.000Z","content":"AGY_LATE_DIFFERING_AUTO_5"}));

    assert!(poll_until(Duration::from_secs(4), || {
        let d = json_out(&sb.run_as("w1:p1", &["result", &t5_id, "--json"], None));
        d["data"]["auto_result"]["body"] == "AGY_LATE_DIFFERING_AUTO_5"
    }));
    let t5_final = json_out(&sb.run_as("w1:p1", &["result", &t5_id, "--json"], None));
    assert_eq!(t5_final["data"]["result_source"], "explicit_reply");
    assert_eq!(t5_final["data"]["reply"]["body"], "AGY_EXPLICIT_FIRST_5");
    assert_eq!(t5_final["data"]["discrepancy"]["detected"], true);
    assert_eq!(
        t5_final["data"]["discrepancy"]["revisions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

// ===========================================================================
// 3. Claude Code: Management dispatch, outcomes, real source/elapsed, & failures
// ===========================================================================

#[test]
fn claude_management_dispatch_and_format_specific_failures() {
    let sb = Issue44Sandbox::new(|shared, _| {
        let shared_cwd = shared.display().to_string();
        json!([
            {
                "pane_id": "w1:p1",
                "name": "lead",
                "agent": "agy",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t1",
                "terminal_id": "term-lead",
                "state_change_seq": 1,
                "agent_session": {"agent": "antigravity_cli", "kind": "id", "source": "herdr:antigravity_cli", "value": "99999999-aaaa-4444-8888-999999999999"},
                "tokens": {"name": "lead", "short": "Lead", "role": "coord"}
            },
            {
                "pane_id": "w1:p2",
                "name": "claude-main",
                "agent": "claude",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t2",
                "terminal_id": "term-cl-main",
                "state_change_seq": 1,
                "agent_session": {"agent": "claude", "kind": "id", "source": "herdr:claude", "value": CLAUDE_MAIN_SID},
                "tokens": {"name": "claude-main", "short": "Claude", "role": "impl"}
            },
            {
                "pane_id": "w1:p3",
                "name": "claude-trunc",
                "agent": "claude",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t3",
                "terminal_id": "term-cl-trunc",
                "state_change_seq": 1,
                "agent_session": {"agent": "claude", "kind": "id", "source": "herdr:claude", "value": CLAUDE_TRUNC_SID},
                "tokens": {"name": "claude-trunc", "short": "ClTrunc"}
            },
            {
                "pane_id": "w1:p4",
                "name": "claude-dup",
                "agent": "claude",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t4",
                "terminal_id": "term-cl-dup",
                "state_change_seq": 1,
                "agent_session": {"agent": "claude", "kind": "id", "source": "herdr:claude", "value": CLAUDE_DUP_SID},
                "tokens": {"name": "claude-dup", "short": "ClDup"}
            },
            {
                "pane_id": "w1:p5",
                "name": "claude-drift",
                "agent": "claude",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t5",
                "terminal_id": "term-cl-drift",
                "state_change_seq": 1,
                "agent_session": {"agent": "claude", "kind": "id", "source": "herdr:claude", "value": CLAUDE_DRIFT_SID},
                "tokens": {"name": "claude-drift", "short": "ClDrift"}
            },
            // Two unverified Claude instances in the SAME directory (terminal_id only, no agent_session)
            {
                "pane_id": "w1:p6",
                "name": "claude-ambig-a",
                "agent": "claude",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t6",
                "terminal_id": "term-cl-ambig-a",
                "state_change_seq": 1,
                "agent_session": null,
                "tokens": {"name": "claude-ambig-a", "short": "ClAmbA"}
            },
            {
                "pane_id": "w1:p7",
                "name": "claude-ambig-b",
                "agent": "claude",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t7",
                "terminal_id": "term-cl-ambig-b",
                "state_change_seq": 1,
                "agent_session": null,
                "tokens": {"name": "claude-ambig-b", "short": "ClAmbB"}
            }
        ])
    });
    let shared_cwd = sb.project_shared.display().to_string();

    // Seed stale prior Turn 0 on `claude-main` + adjacent same-dir session + nested subagents dir!
    let main_log = sb.claude_session_path("-proj-shared", CLAUDE_MAIN_SID);
    sb.append_jsonl(&main_log, &json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"cwd":shared_cwd,"isSidechain":false,"uuid":"u-0","timestamp":"2026-12-18T00:00:00.000Z","message":{"role":"user","content":"stale turn 0"}}));
    sb.append_jsonl(&main_log, &json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"isSidechain":false,"uuid":"a-0","timestamp":"2026-12-18T00:00:01.000Z","message":{"id":"msg_stale_0","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"STALE_CLAUDE_TURN_0_MUST_NEVER_MATCH"}]}}));
    sb.append_jsonl(&main_log, &json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_MAIN_SID,"durationMs":1000}));

    let adj_log = sb.claude_session_path("-proj-shared", CLAUDE_ADJ_SID);
    let subagent_log = sb
        .claude_config_dir
        .join("projects/-proj-shared")
        .join(CLAUDE_MAIN_SID)
        .join("subagents/agent-nested-1.jsonl");

    // 1. Explicit peer `ask` AND management `ask_agent` NEVER auto-complete from Claude transcripts!
    let peer_ask_id = json_out(&sb.run_as(
        "w1:p1",
        &["ask", "claude-main", "--json"],
        Some("peer explicit"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mgmt_ask_id = json_out(&sb.run_manage(
        &["manage", "ask", "claude-main", "--json"],
        Some("mgmt explicit"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.append_jsonl(&main_log, &json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"cwd":shared_cwd,"isSidechain":false,"uuid":"u-e1","message":{"role":"user","content":format!("[pat&mat ask {peer_ask_id}] peer")}}));
    sb.append_jsonl(&main_log, &json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"isSidechain":false,"uuid":"a-e1","message":{"id":"msg_e1","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"MUST_NOT_AUTO_PEER"}]}}));
    sb.append_jsonl(&main_log, &json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"cwd":shared_cwd,"isSidechain":false,"uuid":"u-e2","message":{"role":"user","content":format!("[pat&mat ask {mgmt_ask_id}] mgmt")}}));
    sb.append_jsonl(&main_log, &json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"isSidechain":false,"uuid":"a-e2","message":{"id":"msg_e2","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"MUST_NOT_AUTO_MGMT"}]}}));
    thread::sleep(Duration::from_millis(180));

    let p_res = json_out(&sb.run_as("w1:p1", &["result", &peer_ask_id, "--json"], None));
    assert_eq!(p_res["data"]["answer"], "pending");
    assert_eq!(p_res["data"]["result_mode"], "explicit_reply");
    assert!(p_res["data"]["auto_result"].is_null());

    let m_res = json_out(&sb.run_manage(&["manage", "result", &mgmt_ask_id, "--json"], None));
    assert_eq!(m_res["data"]["answer"], "pending");
    assert_eq!(m_res["data"]["result_mode"], "explicit_reply");
    assert!(m_res["data"]["auto_result"].is_null());

    assert!(
        sb.run_as(
            "w1:p2",
            &["reply", &peer_ask_id, "--json"],
            Some("CLAUDE_EXPLICIT_PEER_OK")
        )
        .status
        .success()
    );
    assert!(
        sb.run_as(
            "w1:p2",
            &["reply", &mgmt_ask_id, "--json"],
            Some("CLAUDE_EXPLICIT_MGMT_OK")
        )
        .status
        .success()
    );

    // 2. Management `send_message` to Claude: excludes adjacent session, nested subagent file,
    //    inline sidechain, multi-line tool_use narration, and pendingBackgroundAgentCount > 0!
    let s1_id = json_out(&sb.run_manage(
        &[
            "manage",
            "send",
            "claude-main",
            "-s",
            "Claude real send",
            "--json",
        ],
        Some("Run audit"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Adjacent session & subagent file get exact marker -> MUST NOT match!
    sb.append_jsonl(&adj_log, &json!({"type":"user","sessionId":CLAUDE_ADJ_SID,"cwd":shared_cwd,"isSidechain":false,"uuid":"u-adj","message":{"role":"user","content":format!("[pat&mat send {s1_id}]")}}));
    sb.append_jsonl(&adj_log, &json!({"type":"assistant","sessionId":CLAUDE_ADJ_SID,"isSidechain":false,"uuid":"a-adj","message":{"id":"msg_adj","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"WRONG_ADJ_CLAUDE_OUTPUT"}]}}));
    sb.append_jsonl(&subagent_log, &json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"cwd":shared_cwd,"isSidechain":true,"agentId":"agent-nested-1","uuid":"u-sub","message":{"role":"user","content":format!("[pat&mat send {s1_id}]")}}));
    sb.append_jsonl(&subagent_log, &json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"isSidechain":true,"agentId":"agent-nested-1","uuid":"a-sub","message":{"id":"msg_sub","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"WRONG_SUBAGENT_OUTPUT"}]}}));
    thread::sleep(Duration::from_millis(160));
    assert_eq!(
        json_out(&sb.run_manage(&["manage", "result", &s1_id, "--json"], None))["data"]["answer"],
        "pending"
    );

    // Real Claude turn: user + multi-line tool_use + sidechain line + tool_result + bg agent pending!
    sb.append_jsonl(&main_log, &json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"cwd":shared_cwd,"isSidechain":false,"uuid":"u-1","timestamp":"2026-12-18T00:02:00.000Z","message":{"role":"user","content":format!("[pat&mat send {s1_id}] Run audit")}}));
    sb.append_jsonl(&main_log, &json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"isSidechain":false,"uuid":"a-1a","message":{"id":"msg_t1","role":"assistant","stop_reason":"tool_use","content":[{"type":"text","text":"INTERIM_TOOL_NARRATION"}]}}));
    sb.append_jsonl(&main_log, &json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"isSidechain":false,"uuid":"a-1b","message":{"id":"msg_t1","role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"toolu_bg_1","name":"Agent","input":{"prompt":"audit","run_in_background":true}}]}}));
    sb.append_jsonl(&main_log, &json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"isSidechain":true,"agentId":"sub-inline","uuid":"a-1s","message":{"id":"msg_s1","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"INLINE_SIDECHAIN_MUST_NOT_MATCH"}]}}));
    sb.append_jsonl(&main_log, &json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"isSidechain":false,"uuid":"u-tr1","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_bg_1","content":"background agent launched"}]}}));
    sb.append_jsonl(&main_log, &json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"isSidechain":false,"uuid":"a-1w","message":{"id":"msg_wait","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Waiting for background agent..."}]}}));
    sb.append_jsonl(&main_log, &json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_MAIN_SID,"durationMs":900,"pendingBackgroundAgentCount":1}));
    thread::sleep(Duration::from_millis(180));
    assert_eq!(
        json_out(&sb.run_manage(&["manage", "result", &s1_id, "--json"], None))["data"]["answer"],
        "pending",
        "pendingBackgroundAgentCount > 0 MUST stay InProgress"
    );

    // Background agent wakes main turn -> multi-line thinking + text `end_turn` + `turn_duration`!
    sb.append_jsonl_batch(
        &main_log,
        &[
            json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"isSidechain":false,"uuid":"u-sys1","promptSource":"system","timestamp":"2026-12-18T00:02:05.000Z","message":{"role":"user","content":"<task-notification>background agent finished</task-notification>"}}),
            json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"isSidechain":false,"uuid":"a-2a","timestamp":"2026-12-18T00:02:06.000Z","message":{"id":"msg_fin_1","role":"assistant","stop_reason":"end_turn","content":[{"type":"thinking","thinking":"summarizing"}]}}),
            json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"isSidechain":false,"uuid":"a-2b","timestamp":"2026-12-18T00:02:06.420Z","message":{"id":"msg_fin_1","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"VERIFIED_CLAUDE_FINAL_OUTPUT"}]}}),
            json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_MAIN_SID,"durationMs":6420,"timestamp":"2026-12-18T00:02:06.420Z"}),
        ],
    );

    let r1_out = sb.run_manage(&["manage", "result", &s1_id, "--wait", "5", "--json"], None);
    assert!(r1_out.status.success());
    let r1 = json_out(&r1_out);
    assert_eq!(r1["data"]["answer"], "answered");
    assert_eq!(r1["data"]["acceptance"], "unverified");
    assert_eq!(r1["data"]["result_source"], "auto_transcript");
    assert_eq!(r1["data"]["result_availability"], "available");
    assert_eq!(
        r1["data"]["auto_result"]["body"],
        "VERIFIED_CLAUDE_FINAL_OUTPUT"
    );
    assert_eq!(r1["data"]["auto_result"]["source"], "claude_project_jsonl");
    assert_eq!(r1["data"]["auto_result"]["session_id"], CLAUDE_MAIN_SID);
    assert_eq!(r1["data"]["auto_result"]["duration_ms"], 6420);
    assert!(r1["data"]["elapsed_ms"].as_i64().unwrap_or(-1) >= 0);

    let r1_text_out = sb.run_manage(&["manage", "result", &s1_id], None);
    assert!(r1_text_out.status.success());
    let r1_text = String::from_utf8_lossy(&r1_text_out.stdout);
    assert!(
        r1_text.contains("transcript_source: claude_project_jsonl"),
        "text={r1_text}"
    );
    assert!(r1_text.contains("turn_duration_ms: 6420"), "text={r1_text}");
    assert!(r1_text.contains("elapsed_ms:"), "text={r1_text}");

    // 3. Clarification, NoOutput, Failed, Interrupted for Claude
    let s_clar_id = json_out(&sb.run_manage(
        &["manage", "send", "claude-main", "--json"],
        Some("Clarify"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl_batch(
        &main_log,
        &[
            json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"uuid":"u-c","timestamp":"2026-12-18T00:03:00.000Z","message":{"role":"user","content":format!("[pat&mat send {s_clar_id}] Clarify")}}),
            json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"uuid":"a-c","timestamp":"2026-12-18T00:03:01.150Z","message":{"id":"msg_c","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Could you clarify whether to target staging or production?"}]}}),
            json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_MAIN_SID,"durationMs":1150,"timestamp":"2026-12-18T00:03:01.150Z"}),
        ],
    );
    let r_clar = json_out(&sb.run_manage(
        &["manage", "result", &s_clar_id, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(r_clar["data"]["result_availability"], "clarification");
    assert_eq!(r_clar["data"]["result_status"], "clarification");
    assert_eq!(
        r_clar["data"]["auto_result"]["source"],
        "claude_project_jsonl"
    );
    assert_eq!(r_clar["data"]["auto_result"]["duration_ms"], 1150);

    let s_no_id = json_out(
        &sb.run_manage(&["manage", "send", "claude-main", "--json"], Some("Quiet")),
    )["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(&main_log, &json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"uuid":"u-n","message":{"role":"user","content":format!("[pat&mat send {s_no_id}] Quiet")}}));
    sb.append_jsonl(&main_log, &json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"uuid":"a-n","message":{"id":"msg_n","role":"assistant","stop_reason":"end_turn","content":[{"type":"thinking","thinking":"nothing"}]}}));
    sb.append_jsonl(&main_log, &json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_MAIN_SID,"durationMs":410}));
    let r_no_out = sb.run_manage(
        &["manage", "result", &s_no_id, "--wait", "5", "--json"],
        None,
    );
    assert_eq!(r_no_out.status.code(), Some(14));
    let r_no = json_out(&r_no_out);
    assert_eq!(r_no["data"]["result_availability"], "no_output");
    assert!(
        r_no["data"]["completed_at"].is_null(),
        "Claude NoOutput must leave completed_at null: {r_no}"
    );
    assert!(
        r_no["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Claude turn")
    );
    assert!(
        sb.run_as(
            "w1:p2",
            &["reply", &s_no_id, "--json"],
            Some("CLAUDE_FALLBACK_AFTER_NO_OUTPUT")
        )
        .status
        .success()
    );
    let r_no_after = json_out(&sb.run_manage(&["manage", "result", &s_no_id, "--json"], None));
    assert!(
        r_no_after["data"]["completed_at"].is_i64(),
        "explicit reply after Claude NoOutput must set completed_at: {r_no_after}"
    );

    let s_fail_id = json_out(
        &sb.run_manage(&["manage", "send", "claude-main", "--json"], Some("Fail")),
    )["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(&main_log, &json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"uuid":"u-f","message":{"role":"user","content":format!("[pat&mat send {s_fail_id}] Fail")}}));
    sb.append_jsonl(&main_log, &json!({"type":"assistant","sessionId":CLAUDE_MAIN_SID,"uuid":"a-f","isApiErrorMessage":true,"error":"billing_error","message":{"id":"msg_f","role":"assistant","stop_reason":"stop_sequence","content":[{"type":"text","text":"Payment past due"}]}}));
    let r_fail_out = sb.run_manage(
        &["manage", "result", &s_fail_id, "--wait", "5", "--json"],
        None,
    );
    assert_eq!(r_fail_out.status.code(), Some(14));
    let r_fail = json_out(&r_fail_out);
    assert_eq!(r_fail["data"]["result_availability"], "failed");
    assert_eq!(r_fail["data"]["result_status"], "failed");

    let s_int_id = json_out(&sb.run_manage(
        &["manage", "send", "claude-main", "--json"],
        Some("Interrupt"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(&main_log, &json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"uuid":"u-i1","timestamp":"2026-12-18T00:05:00.000Z","message":{"role":"user","content":format!("[pat&mat send {s_int_id}] Interrupt")}}));
    sb.append_jsonl(&main_log, &json!({"type":"user","sessionId":CLAUDE_MAIN_SID,"uuid":"u-i2","timestamp":"2026-12-18T00:05:01.600Z","message":{"role":"user","content":[{"type":"text","text":"[Request interrupted by user]"}]}}));
    let r_int_out = sb.run_manage(
        &["manage", "result", &s_int_id, "--wait", "5", "--json"],
        None,
    );
    assert_eq!(r_int_out.status.code(), Some(14));
    let r_int = json_out(&r_int_out);
    assert_eq!(r_int["error"]["code"], "interrupted");
    assert_eq!(r_int["data"]["result_availability"], "interrupted");

    // 4. Claude format-specific failure samples -> `unmatched` + explicit reply preserved!
    // 4a. Truncated `stop_reason: "max_tokens"`
    let s_tr_id = json_out(&sb.run_manage(
        &["manage", "send", "claude-trunc", "--json"],
        Some("MaxTok"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let trunc_log = sb.claude_session_path("-proj-shared", CLAUDE_TRUNC_SID);
    sb.append_jsonl_batch(
        &trunc_log,
        &[
            json!({"type":"user","sessionId":CLAUDE_TRUNC_SID,"cwd":shared_cwd,"uuid":"u-1","message":{"role":"user","content":format!("[pat&mat send {s_tr_id}] MaxTok")}}),
            json!({"type":"assistant","sessionId":CLAUDE_TRUNC_SID,"uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"max_tokens","content":[{"type":"text","text":"cut off output"}]}}),
        ],
    );
    assert!(poll_until(Duration::from_secs(3), || {
        json_out(&sb.run_manage(&["manage", "result", &s_tr_id, "--json"], None))["data"]["result_availability"]
            == "unmatched"
    }));
    assert!(
        sb.run_as(
            "w1:p3",
            &["reply", &s_tr_id, "--json"],
            Some("EXPLICIT_AFTER_CLAUDE_MAX_TOKENS")
        )
        .status
        .success()
    );

    // 4b. Duplicate trailing `end_turn` entry
    let s_dup_id =
        json_out(&sb.run_manage(&["manage", "send", "claude-dup", "--json"], Some("Dup")))["data"]
            ["id"]
            .as_str()
            .unwrap()
            .to_string();
    let dup_log = sb.claude_session_path("-proj-shared", CLAUDE_DUP_SID);
    sb.append_jsonl_batch(
        &dup_log,
        &[
            json!({"type":"user","sessionId":CLAUDE_DUP_SID,"cwd":shared_cwd,"uuid":"u-1","message":{"role":"user","content":format!("[pat&mat send {s_dup_id}] Dup")}}),
            json!({"type":"assistant","sessionId":CLAUDE_DUP_SID,"uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"First final"}]}}),
            json!({"type":"assistant","sessionId":CLAUDE_DUP_SID,"uuid":"a-2","message":{"id":"msg_2","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Duplicate trailing final"}]}}),
        ],
    );
    assert!(poll_until(Duration::from_secs(3), || {
        json_out(&sb.run_manage(&["manage", "result", &s_dup_id, "--json"], None))["data"]["result_availability"]
            == "unmatched"
    }));
    assert!(
        sb.run_as(
            "w1:p4",
            &["reply", &s_dup_id, "--json"],
            Some("EXPLICIT_AFTER_CLAUDE_DUP")
        )
        .status
        .success()
    );

    // 4c. Format drift (unknown `stop_reason`)
    let s_dr_id = json_out(
        &sb.run_manage(&["manage", "send", "claude-drift", "--json"], Some("Drift")),
    )["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let drift_log = sb.claude_session_path("-proj-shared", CLAUDE_DRIFT_SID);
    sb.append_jsonl_batch(
        &drift_log,
        &[
            json!({"type":"user","sessionId":CLAUDE_DRIFT_SID,"cwd":shared_cwd,"uuid":"u-1","message":{"role":"user","content":format!("[pat&mat send {s_dr_id}] Drift")}}),
            json!({"type":"assistant","sessionId":CLAUDE_DRIFT_SID,"uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"v3_new_finish","content":[{"type":"text","text":"drifted"}]}}),
        ],
    );
    assert!(poll_until(Duration::from_secs(3), || {
        json_out(&sb.run_manage(&["manage", "result", &s_dr_id, "--json"], None))["data"]["result_availability"]
            == "unmatched"
    }));
    assert!(
        sb.run_as(
            "w1:p5",
            &["reply", &s_dr_id, "--json"],
            Some("EXPLICIT_AFTER_CLAUDE_DRIFT")
        )
        .status
        .success()
    );

    // 4d. Same-directory multi-instance ambiguity (both `claude-ambig-a` and `claude-ambig-b` live
    //     in `shared_cwd` without verified `agent_session` UUIDs!)
    assert!(
        sb.run_manage(&["manage", "who", "--json"], None)
            .status
            .success()
    );
    let s_amb_id = json_out(&sb.run_manage(
        &["manage", "send", "claude-ambig-a", "--json"],
        Some("Ambiguous"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let amb_log = sb.claude_session_path("-proj-shared", "88888888-cccc-4444-8888-888888888888");
    sb.append_jsonl_batch(
        &amb_log,
        &[
            json!({"type":"user","sessionId":"88888888-cccc-4444-8888-888888888888","cwd":shared_cwd,"uuid":"u-1","message":{"role":"user","content":format!("[pat&mat send {s_amb_id}] Ambiguous")}}),
            json!({"type":"assistant","sessionId":"88888888-cccc-4444-8888-888888888888","uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"MUST_NOT_MATCH_AMBIGUOUS_DIR"}]}}),
        ],
    );
    assert!(poll_until(Duration::from_secs(3), || {
        json_out(&sb.run_manage(&["manage", "result", &s_amb_id, "--json"], None))["data"]["result_availability"]
            == "unmatched"
    }));
    let amb_doc = json_out(&sb.run_manage(&["manage", "result", &s_amb_id, "--json"], None));
    assert_eq!(amb_doc["data"]["answer"], "pending");
    assert!(
        sb.run_as(
            "w1:p6",
            &["reply", &s_amb_id, "--json"],
            Some("EXPLICIT_AFTER_CLAUDE_AMBIGUOUS")
        )
        .status
        .success()
    );
}

// ===========================================================================
// 4. Claude Code: Parent-child continuous turns, early pull suppression,
//    bystander non-consumption, & late correction (both orders, no double-advance)
// ===========================================================================

#[test]
fn claude_parent_child_continuous_turns_reconciliation_and_notifications() {
    let sb = Issue44Sandbox::new(|shared, _| {
        let shared_cwd = shared.display().to_string();
        json!([
            {
                "pane_id": "w1:p1",
                "name": "parent",
                "agent": "agy",
                "agent_status": "idle",
                "cwd": shared_cwd,
                "tab_id": "t1",
                "terminal_id": "term-parent",
                "state_change_seq": 1,
                "agent_session": {"agent": "antigravity_cli", "kind": "id", "source": "herdr:antigravity_cli", "value": "99999999-aaaa-4444-8888-222222222222"},
                "tokens": {"name": "parent", "short": "Parent", "role": "lead"}
            }
        ])
    });
    let shared_cwd = sb.project_shared.display().to_string();

    let child_log = sb.claude_session_path("-proj-shared", CLAUDE_CHILD_SID);

    // Turn 1: `spawn claude --prompt` + early initiator pull suppresses unstarted success notification!
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            &shared_cwd,
            "--full-name",
            "claude-child",
            "--prompt",
            "Claude Turn 1 initial task",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "spawn claude failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc = json_out(&sp);
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let t1_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.append_jsonl_batch(
        &child_log,
        &[
            json!({"type":"user","sessionId":CLAUDE_CHILD_SID,"cwd":shared_cwd,"isSidechain":false,"uuid":"u-c1","timestamp":"2026-12-18T01:00:00.000Z","message":{"role":"user","content":format!("[pat&mat ask {t1_id}] Claude Turn 1 initial task")}}),
            json!({"type":"assistant","sessionId":CLAUDE_CHILD_SID,"isSidechain":false,"uuid":"a-c1","timestamp":"2026-12-18T01:00:02.150Z","message":{"id":"msg_c1","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"CLAUDE_TURN1_SUCCESS"}]}}),
            json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_CHILD_SID,"durationMs":2150,"timestamp":"2026-12-18T01:00:02.150Z"}),
        ],
    );

    let t1_res = json_out(&sb.run_as("w1:p1", &["result", &t1_id, "--wait", "5", "--json"], None));
    assert_eq!(t1_res["data"]["turn"], 1);
    assert_eq!(t1_res["data"]["turn_state"], "closed");
    assert_eq!(t1_res["data"]["terminal_outcome"], "answered");
    assert_eq!(t1_res["data"]["result_source"], "auto_transcript");
    assert_eq!(
        t1_res["data"]["auto_result"]["source"],
        "claude_project_jsonl"
    );
    assert_eq!(
        t1_res["data"]["auto_result"]["body"],
        "CLAUDE_TURN1_SUCCESS"
    );
    assert_eq!(t1_res["data"]["auto_result"]["duration_ms"], 2150);
    assert_eq!(t1_res["data"]["notification_suppressed"], true);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        sb.count_deliveries_to("w1:p1", &t1_id),
        0,
        "early initiator pull must suppress unstarted Claude success notification"
    );

    // Turn 2: `ask claude-child` — bystander (`manage tasks` + `manage result`) does NOT consume notification!
    sb.set_agent_status(&child_pane, "idle");
    let t2_ask = sb.run_as(
        "w1:p1",
        &["ask", "claude-child", "--json"],
        Some("Claude Turn 2"),
    );
    assert!(t2_ask.status.success());
    let t2_id = json_out(&t2_ask)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.append_jsonl(&child_log, &json!({"type":"user","sessionId":CLAUDE_CHILD_SID,"cwd":shared_cwd,"isSidechain":false,"uuid":"u-c2","message":{"role":"user","content":format!("[pat&mat ask {t2_id}] Claude Turn 2")}}));
    sb.append_jsonl(&child_log, &json!({"type":"assistant","sessionId":CLAUDE_CHILD_SID,"isSidechain":false,"uuid":"a-c2","message":{"id":"msg_c2","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"CLAUDE_TURN2_BYSTANDER_CHECK"}]}}));
    sb.append_jsonl(&child_log, &json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_CHILD_SID,"durationMs":1300}));

    let _ = sb.run_manage(&["manage", "tasks", "--json"], None);
    let bystander =
        json_out(&sb.run_manage(&["manage", "result", &t2_id, "--wait", "5", "--json"], None));
    assert_eq!(
        bystander["data"]["auto_result"]["body"],
        "CLAUDE_TURN2_BYSTANDER_CHECK"
    );
    assert!(bystander["data"]["notification_suppressed"].is_null());

    assert!(
        poll_until(Duration::from_secs(4), || sb
            .count_deliveries_to("w1:p1", &t2_id)
            == 1),
        "bystander query must NEVER consume original initiator notification"
    );

    // Turn 3: Clarification closes Turn 3 (allowing Turn 4) and still notifies initiator.
    let t3_ask = sb.run_as(
        "w1:p1",
        &["ask", "claude-child", "--json"],
        Some("Claude Turn 3"),
    );
    assert!(t3_ask.status.success());
    let t3_id = json_out(&t3_ask)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(&child_log, &json!({"type":"user","sessionId":CLAUDE_CHILD_SID,"cwd":shared_cwd,"uuid":"u-c3","message":{"role":"user","content":format!("[pat&mat ask {t3_id}] Claude Turn 3")}}));
    sb.append_jsonl(&child_log, &json!({"type":"assistant","sessionId":CLAUDE_CHILD_SID,"uuid":"a-c3","message":{"id":"msg_c3","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Please clarify which target branch to use?"}]}}));
    sb.append_jsonl(&child_log, &json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_CHILD_SID,"durationMs":900}));

    let t3_res = json_out(&sb.run_as("w1:p1", &["result", &t3_id, "--wait", "5", "--json"], None));
    assert_eq!(t3_res["data"]["turn"], 3);
    assert_eq!(t3_res["data"]["turn_state"], "closed");
    assert_eq!(t3_res["data"]["result_availability"], "clarification");
    assert!(
        poll_until(Duration::from_secs(4), || sb
            .count_deliveries_to("w1:p1", &t3_id)
            == 1),
        "clarification notification must still be delivered to original initiator"
    );

    // Turn 4: Auto-result closes Turn 4 -> parent starts Turn 5 -> late explicit correction on Turn 4
    // supersedes Turn 4 without double-advancing or disturbing Turn 5!
    let t4_ask = sb.run_as(
        "w1:p1",
        &["ask", "claude-child", "--json"],
        Some("Claude Turn 4"),
    );
    assert!(t4_ask.status.success());
    let t4_id = json_out(&t4_ask)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.append_jsonl(&child_log, &json!({"type":"user","sessionId":CLAUDE_CHILD_SID,"cwd":shared_cwd,"uuid":"u-c4","message":{"role":"user","content":format!("[pat&mat ask {t4_id}] Claude Turn 4")}}));
    sb.append_jsonl(&child_log, &json!({"type":"assistant","sessionId":CLAUDE_CHILD_SID,"uuid":"a-c4","message":{"id":"msg_c4","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"CLAUDE_DRAFT_AUTO_4"}]}}));
    sb.append_jsonl(&child_log, &json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_CHILD_SID,"durationMs":1100}));
    let t4_auto = json_out(&sb.run_as("w1:p1", &["result", &t4_id, "--wait", "5", "--json"], None));
    assert_eq!(t4_auto["data"]["turn"], 4);
    assert_eq!(t4_auto["data"]["turn_state"], "closed");

    let t5_ask = sb.run_as(
        "w1:p1",
        &["ask", "claude-child", "--json"],
        Some("Claude Turn 5"),
    );
    assert!(t5_ask.status.success());
    let t5_doc = json_out(&t5_ask);
    assert_eq!(t5_doc["data"]["turn"], 5);
    let t5_id = t5_doc["data"]["id"].as_str().unwrap().to_string();
    sb.set_agent_status(&child_pane, "working");

    assert!(
        sb.run_as(
            &child_pane,
            &["reply", &t4_id, "--json"],
            Some("CLAUDE_CORRECTED_EXPLICIT_4")
        )
        .status
        .success()
    );
    let t4_after = json_out(&sb.run_as("w1:p1", &["result", &t4_id, "--json"], None));
    assert_eq!(
        t4_after["data"]["result_source"],
        "explicit_reply_corrected"
    );
    assert_eq!(
        t4_after["data"]["reply"]["body"],
        "CLAUDE_CORRECTED_EXPLICIT_4"
    );
    assert_eq!(
        t4_after["data"]["auto_result"]["body"],
        "CLAUDE_DRAFT_AUTO_4"
    );
    assert_eq!(t4_after["data"]["discrepancy"]["detected"], true);
    assert_eq!(
        t4_after["data"]["discrepancy"]["revisions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(poll_until(Duration::from_secs(4), || sb
        .count_deliveries_to("w1:p1", &t4_id)
        == 1));

    let t5_mid = json_out(&sb.run_as("w1:p1", &["result", &t5_id, "--json"], None));
    assert_eq!(t5_mid["data"]["turn"], 5);
    assert_eq!(t5_mid["data"]["turn_state"], "active");

    // Reverse arrival order on Turn 5: explicit reply FIRST, then differing Claude auto-result!
    assert!(
        sb.run_as(
            &child_pane,
            &["reply", &t5_id, "--json"],
            Some("CLAUDE_EXPLICIT_FIRST_5")
        )
        .status
        .success()
    );
    sb.append_jsonl(&child_log, &json!({"type":"user","sessionId":CLAUDE_CHILD_SID,"cwd":shared_cwd,"uuid":"u-c5","message":{"role":"user","content":format!("[pat&mat ask {t5_id}] Claude Turn 5")}}));
    sb.append_jsonl(&child_log, &json!({"type":"assistant","sessionId":CLAUDE_CHILD_SID,"uuid":"a-c5","message":{"id":"msg_c5","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"CLAUDE_LATE_DIFFERING_AUTO_5"}]}}));
    sb.append_jsonl(&child_log, &json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_CHILD_SID,"durationMs":950}));

    assert!(poll_until(Duration::from_secs(4), || {
        let d = json_out(&sb.run_as("w1:p1", &["result", &t5_id, "--json"], None));
        d["data"]["auto_result"]["body"] == "CLAUDE_LATE_DIFFERING_AUTO_5"
    }));
    let t5_final = json_out(&sb.run_as("w1:p1", &["result", &t5_id, "--json"], None));
    assert_eq!(t5_final["data"]["result_source"], "explicit_reply");
    assert_eq!(t5_final["data"]["reply"]["body"], "CLAUDE_EXPLICIT_FIRST_5");
    assert_eq!(t5_final["data"]["discrepancy"]["detected"], true);
    assert_eq!(
        t5_final["data"]["discrepancy"]["revisions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}
