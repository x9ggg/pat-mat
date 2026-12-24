//! End-to-end integration tests for Phase 2 Issue #28 (`[25] 子任务进度与名片展示`):
//! - AC1: Daemon as unique writer of `patmat.*` metadata projecting `(instance_id, turn, revision,
//!   updated_at)` compact progress one-way to `herdr` tokens and `hc` labels, keeping `who --mine`,
//!   machine JSON, `me`, `herdr` sidebar, and `mods/patmat/main.js` floating cards 100% consistent,
//!   with monotonic revision advancement, terminal-reuse residue scrubbing, and legacy `herdr`
//!   sidebar migration detection in `doctor`.
//! - AC2: `patmat peek <child> [--lines N] [--json]` and MCP `peek` (default 30 lines, max 200,
//!   honest dual-host `supports_screen_ansi`, structured blocking prompt location reserved for #30),
//!   ADR 0006 parent-only isolation, zero `operations` writes, and full-tree canary scan proving
//!   ZERO screen bytes enter SQLite, WAL, SHM, logs, backups, or `PATMAT_MCP_LOG`.
//! - AC3: While one sub-agent is blocked, another sub-agent continues delivery, reply, and result
//!   queries without blocking; per-turn queries across closed + recreated same-name sessions never
//!   cross-talk.
//! - Capability negotiation: clients fail closed with `daemon_capability_unsupported` (exit 12)
//!   when calling `peek` against a legacy daemon lacking `peek.progress.v1`; `patmat-manage`
//!   remains strictly 3 tools.

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::DOING_TTL_MS;
use patmat_proto::{
    DAEMON_CAPABILITIES, HelloResult, MAX_FRAME_BYTES, PROTO_VERSION, RpcError, RpcResponse,
    capability, management_mcp_tools, parse_request, read_frame, rpc_code, write_frame,
};
use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

struct PeekSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    config_dir: PathBuf,
    socket_path: PathBuf,
}

impl PeekSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm28-")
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

        let socket_path = sock_dir.path().join("d.sock");
        Self {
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

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap()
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
        c.env("MOCK_STATE", &self.mock_state);
        c.env("PATMAT_TEST_MODE", "1");
        c.env("PATMAT_STATE_DIR", &self.state_dir);
        c.env("PATMAT_CONFIG_DIR", &self.config_dir);
        c.env("PATMAT_SOCKET", &self.socket_path);
        c
    }

    fn run_no_stdin(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut c = self.cmd(args);
        for &(k, v) in envs {
            c.env(k, v);
        }
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.output().unwrap()
    }

    fn run_with_stdin(&self, args: &[&str], envs: &[(&str, &str)], input: &str) -> Output {
        let mut c = self.cmd(args);
        for &(k, v) in envs {
            c.env(k, v);
        }
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn mcp_call(&self, envs: &[(&str, &str)], tool: &str, arguments: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": arguments
            }
        });
        let out = self.run_with_stdin(&["mcp"], envs, &format!("{req}\n"));
        assert!(
            out.status.success(),
            "mcp exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let first_line = stdout.lines().next().expect("mcp response line");
        serde_json::from_str(first_line).expect("valid mcp json-rpc response")
    }

    fn install_dummy_cli(&self, name: &str) {
        write_exec(
            &self.bin_dir.join(name),
            &format!(
                "#!/usr/bin/env bash\nif [ \"${{1:-}}\" = \"--version\" ]; then printf '{name} 1.0.0\\n'; fi\nexit 0\n"
            ),
        );
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"

case "${1:-}" in
  --version)
    printf 'herdr 0.9.5-mock\n'
    ;;
  integration)
    if [ "${2:-}" = status ]; then
      printf 'claude: current (/mock)\ncodex: current (/mock)\n'
    fi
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
      rename)
        pane=$1 newname=$2
        if jq -e --arg n "$newname" --arg p "$pane" 'any(.result.agents[]; .pane_id != $p and .name == $n)' "$state/agents.json" >/dev/null; then
          printf '{"error":{"code":"agent_name_taken","message":"name taken: %s"}}\n' "$newname" >&2
          exit 1
        fi
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$newname" '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
      prompt)
        target=$1 text=$2
        pane=$(jq -r --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0].pane_id // $t' "$state/agents.json")
        st=$(jq -r --arg p "$pane" '[.result.agents[] | select(.pane_id == $p)][0].agent_status // "idle"' "$state/agents.json")
        if [ "$st" = "blocked" ]; then
          printf '{"error":{"code":"agent_blocked","message":"blocked"}}\n' >&2
          exit 1
        fi
        jq -cn --arg pane "$pane" --arg text "$text" '{pane: $pane, text: $text}' >>"$state/deliveries"
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(if .pane_id == $p then .state_change_seq = ((.state_change_seq // 0) + 1) | .agent_status = "working" else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true,"agent_status":"working"}}\n'
        ;;
      read)
        target=$1
        if [ -f "$state/screen_${target}" ]; then
          cat "$state/screen_${target}"
        elif [ -f "$state/screen" ]; then
          cat "$state/screen"
        else
          printf '› \n'
        fi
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
        if jq -e --arg n "$name" 'any(.result.agents[]; .name == $n)' "$state/agents.json" >/dev/null 2>&1; then
          printf '{"error":{"code":"agent_name_taken","message":"name taken: %s"}}\n' "$name" >&2
          exit 1
        fi
        seq=$(cat "$state/spawn_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/spawn_seq"
        tab_id=$(cat "$state/tab_for_${pane}" 2>/dev/null || echo "tab-${seq}")
        init_status=$(cat "$state/spawn_status_${name}" 2>/dev/null || echo "idle")
        sess_val="sess-${pane}-${name}-${seq}"
        tmp=$(mktemp)
        jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg sv "$sess_val" --arg st "$init_status" \
          '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:$st, cwd:"/tmp", tab_id:$tab, terminal_id:("term_" + $p + "_" + $sv), state_change_seq:1, agent_session:{agent:$k, source:("herdr:" + $k), kind:"id", value:$sv}, tokens:{}}]' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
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
        tmp=$(mktemp)
        cp "$state/agents.json" "$tmp"
        while [ $# -gt 0 ]; do
          case "$1" in
            --token)
              kv=$2
              k=${kv%%=*}
              v=${kv#*=}
              jq --arg p "$pane" --arg k "$k" --arg v "$v" \
                '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp.2"
              mv "$tmp.2" "$tmp"
              shift 2
              ;;
            --clear-token)
              k=$2
              jq --arg p "$pane" --arg k "$k" \
                '.result.agents |= map(if .pane_id == $p then del(.tokens[$k]) else . end)' "$tmp" >"$tmp.2"
              mv "$tmp.2" "$tmp"
              shift 2
              ;;
            --source | --ttl-ms)
              shift 2
              ;;
            *) shift ;;
          esac
        done
        mv "$tmp" "$state/agents.json"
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
        seq=$(cat "$state/tab_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/tab_seq"
        tab_id="tab-new-${seq}"
        pane_id="w1:p$((90 + seq))"
        printf '%s\n' "$tab_id" >"$state/tab_for_${pane_id}"
        printf '{"result":{"tab":{"tab_id":"%s"},"root_pane":{"pane_id":"%s"}}}\n' "$tab_id" "$pane_id"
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
    for kv in "$@"; do
      k=${kv%%=*}
      v=${kv#*=}
      if [ -z "$v" ]; then
        jq --arg a "$addr" --arg k "$k" \
          '.result.terminals |= map(if .address == $a then del(.labels[$k]) else . end)' "$tmp" >"$tmp.2"
      else
        jq --arg a "$addr" --arg k "$k" --arg v "$v" \
          '.result.terminals |= map(if .address == $a then .labels = ((.labels // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp.2"
      fi
      mv "$tmp.2" "$tmp"
    done
    mv "$tmp" "$state/terminals.json"
    printf '{"ok":true}\n'
    ;;
  send)
    addr=$2 text=$3
    st=$(jq -r --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0].status.state // "idle"' "$state/terminals.json")
    if [ "$st" = "blocked" ]; then
      printf '{"error":{"kind":"blocked","message":"blocked"}}\n' >&2
      exit 1
    fi
    jq -cn --arg pane "$addr" --arg text "$text" '{pane: $pane, text: $text}' >>"$state/hc_deliveries"
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .turn = ((.turn // 0) + 1) | .status.state = "working" else . end)' "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"started":true}\n'
    ;;
  read)
    addr=$2; shift 2
    has_lines=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --lines) has_lines=1; shift 2 ;;
        *) shift ;;
      esac
    done
    rmode=$(cat "$state/hc_read_mode_${addr}" 2>/dev/null || echo ok)
    if [ "$has_lines" = "1" ]; then
      case "$rmode" in
        timeout)
          printf '{"error":{"kind":"timeout","message":"scrollback timed out"}}\n' >&2
          exit 1
          ;;
        read_failed)
          printf '{"error":{"kind":"read_failed","message":"scrollback read failed"}}\n' >&2
          exit 1
          ;;
      esac
      if [ -f "$state/hc_scrollback_${addr}" ]; then
        cat "$state/hc_scrollback_${addr}"
        exit 0
      fi
    fi
    if [ -f "$state/hc_screen_${addr}" ]; then
      cat "$state/hc_screen_${addr}"
    elif [ -f "$state/hc_screen" ]; then
      cat "$state/hc_screen"
    else
      printf '› \n'
    fi
    ;;
  run)
    shift
    name="" cwd="" labels_json="{}"
    while [ $# -gt 0 ]; do
      case "$1" in
        --name) name=$2; shift 2 ;;
        --cwd) cwd=$2; shift 2 ;;
        --label)
          kv=$2; k=${kv%%=*}; v=${kv#*=}
          labels_json=$(jq -cn --argjson obj "$labels_json" --arg k "$k" --arg v "$v" '$obj + {($k): $v}')
          shift 2
          ;;
        --) shift; break ;;
        *) shift ;;
      esac
    done
    prog=$(basename "${1:-claude}")
    seq=$(cat "$state/hc_run_seq" 2>/dev/null || echo 0)
    seq=$((seq + 1))
    printf '%s\n' "$seq" >"$state/hc_run_seq"
    addr="t$((80 + seq))"
    pid=$((5000 + seq))
    created_ms=$((1700000000000 + seq * 1000))
    parent_id="${HC_TERMINAL_ID:-}"
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg p "$prog" --arg c "$cwd" --arg par "$parent_id" \
      --argjson pid "$pid" --argjson cm "$created_ms" --argjson lbl "$labels_json" \
      '.result.terminals += [{address:$a, name:$n, state:"live", reported:true, parent:(if $par == "" then null else $par end), turn:1, pid:$pid, created_ms:$cm, cwd:$c, program:{name:$p, pid:$pid}, foreground:{name:$p, pid:$pid, cwd:$c}, status:{app:$p, state:"idle"}, labels:$lbl}]' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"address":"%s"}\n' "$addr"
    ;;
  kill)
    addr=$2
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .state = "exited" else . end)' "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"ok":true}\n'
    ;;
  rm)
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

    fn seed_herdr_two_peers(&self) {
        fs::write(
            self.mock_state.join("agents.json"),
            json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p1",
                            "name": "lead",
                            "agent": "claude",
                            "agent_status": "idle",
                            "cwd": "/tmp/lead",
                            "terminal_id": "term_p1",
                            "state_change_seq": 1,
                            "agent_session": { "agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-lead-1" },
                            "tokens": { "name": "lead", "short": "主控", "role": "coordinator" }
                        },
                        {
                            "pane_id": "w1:p2",
                            "name": "peer",
                            "agent": "claude",
                            "agent_status": "idle",
                            "cwd": "/tmp/peer",
                            "terminal_id": "term_p2",
                            "state_change_seq": 1,
                            "agent_session": { "agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-peer-1" },
                            "tokens": { "name": "peer", "short": "同事", "role": "peer dev" }
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();
    }

    fn seed_hc_two_peers(&self) {
        fs::write(
            self.mock_state.join("terminals.json"),
            json!({
                "result": {
                    "terminals": [
                        {
                            "address": "t1",
                            "name": "lead",
                            "state": "live",
                            "reported": true,
                            "turn": 1,
                            "pid": 4101,
                            "created_ms": 1700000000001i64,
                            "cwd": "/tmp/lead",
                            "program": { "name": "claude", "pid": 4101 },
                            "foreground": { "name": "claude", "pid": 4101, "cwd": "/tmp/lead" },
                            "status": { "app": "claude", "state": "idle" },
                            "labels": { "patmat.name": "lead", "patmat.short": "主控", "patmat.role": "coordinator" }
                        },
                        {
                            "address": "t2",
                            "name": "peer",
                            "state": "live",
                            "reported": true,
                            "turn": 1,
                            "pid": 4102,
                            "created_ms": 1700000000002i64,
                            "cwd": "/tmp/peer",
                            "program": { "name": "claude", "pid": 4102 },
                            "foreground": { "name": "claude", "pid": 4102, "cwd": "/tmp/peer" },
                            "status": { "app": "claude", "state": "idle" },
                            "labels": { "patmat.name": "peer", "patmat.short": "同事", "patmat.role": "peer dev" }
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();
    }

    fn stop_daemon(&self) {
        for _ in 0..10 {
            let out = self.cmd(&["daemon", "stop"]).output();
            if matches!(out, Ok(ref o) if o.status.success()) || !self.socket_path.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for PeekSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn parse_stdout_json(out: &Output) -> Value {
    let s = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&s).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON stdout ({e}):\nstdout: {s}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn scan_dir_for_canary(dir: &Path, canary: &str) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                if let Ok(bytes) = fs::read(&p) {
                    if bytes.windows(canary.len()).any(|w| w == canary.as_bytes()) {
                        hits.push(p);
                    }
                }
            }
        }
    }
    hits
}

#[test]
fn ac1_dual_host_progress_projection_parity_who_mine_tokens_and_main_js() {
    let sb = PeekSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.seed_herdr_two_peers();
    sb.seed_hc_two_peers();

    // --- Part A: herdr ---
    let lead_herdr = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let sp_h = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "sub-h",
            "--name",
            "子H",
            "--role",
            "impl",
            "--cwd",
            "/tmp",
            "--prompt",
            "Run unit tests and report.",
            "--json",
        ],
        &lead_herdr,
    );
    assert_eq!(
        sp_h.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&sp_h.stderr)
    );
    let sp_h_json = parse_stdout_json(&sp_h);
    let child_h_id = sp_h_json["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_h_pane = sp_h_json["data"]["pane_id"].as_str().unwrap().to_string();
    let ask1_h = sp_h_json["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // `who --mine --json` projects compact progress monotonically to `card_projections` AND herdr tokens.
    let who1 = sb.run_no_stdin(&["who", "--mine", "--json"], &lead_herdr);
    assert_eq!(who1.status.code(), Some(0));
    let who1_json = parse_stdout_json(&who1);
    let m1 = &who1_json["data"]["matches"][0];
    assert_eq!(m1["progress"]["instance_id"], child_h_id);
    assert_eq!(m1["progress"]["turn"], 1);
    let rev1 = m1["progress"]["revision"].as_i64().unwrap();
    assert!(rev1 >= 1);
    assert_eq!(m1["progress"]["label"], "T1 · working");
    assert_eq!(m1["progress"]["waiting_on"], "child");

    // Verify `herdr` agents.json tokens match `who --mine --json` 1-to-1!
    let herdr_state: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    let herdr_child = herdr_state["result"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == child_h_pane)
        .unwrap();
    assert_eq!(herdr_child["tokens"]["instance_id"], child_h_id);
    assert_eq!(herdr_child["tokens"]["turn"], "1");
    assert_eq!(herdr_child["tokens"]["progress_rev"], rev1.to_string());
    assert_eq!(herdr_child["tokens"]["progress"], "T1 · working");
    assert_eq!(herdr_child["tokens"]["waiting_on"], "child");

    // `who --mine` human text AND strictly read-only `me --json` agree on the same projection.
    let who_txt = sb.run_no_stdin(&["who", "--mine"], &lead_herdr);
    assert!(
        String::from_utf8_lossy(&who_txt.stdout).contains("T1 · working"),
        "who --mine text missing progress: {}",
        String::from_utf8_lossy(&who_txt.stdout)
    );
    let me_out = sb.run_no_stdin(&["me", "--json"], &lead_herdr);
    let me_json = parse_stdout_json(&me_out);
    assert_eq!(
        me_json["data"]["children"][0]["progress"]["label"],
        "T1 · working"
    );
    assert_eq!(me_json["data"]["children"][0]["progress"]["revision"], rev1);

    // Child replies -> turn closes -> `who --mine --json` advances revision monotonically (`rev2 > rev1`).
    let child_herdr = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", child_h_pane.as_str())];
    let rep = sb.run_with_stdin(&["reply", &ask1_h], &child_herdr, "all tests green");
    assert_eq!(
        rep.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rep.stderr)
    );
    let who2 = sb.run_no_stdin(&["who", "--mine", "--json"], &lead_herdr);
    let who2_json = parse_stdout_json(&who2);
    let rev2 = who2_json["data"]["matches"][0]["progress"]["revision"]
        .as_i64()
        .unwrap();
    assert!(rev2 > rev1, "revision must advance monotonically");
    assert_eq!(
        who2_json["data"]["matches"][0]["progress"]["label"],
        "T1 · answered"
    );
    assert_eq!(
        who2_json["data"]["matches"][0]["progress"]["waiting_on"],
        "none"
    );

    // Child finishes Turn 1 and returns to idle prompt before Turn 2 ask.
    {
        let mut doc: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
                .unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == child_h_pane {
                a["agent_status"] = json!("idle");
            }
        }
        fs::write(
            sb.mock_state.join("agents.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
    }

    // Turn 2 via `ask` immediately advances projection to turn 2, `rev3 > rev2`!
    let ask2 = sb.run_with_stdin(
        &["ask", "sub-h", "--json"],
        &lead_herdr,
        "Check edge case 2",
    );
    assert_eq!(
        ask2.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ask2.stderr)
    );
    let herdr_state2: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    let herdr_child2 = herdr_state2["result"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == child_h_pane)
        .unwrap();
    assert_eq!(herdr_child2["tokens"]["turn"], "2");
    let rev3: i64 = herdr_child2["tokens"]["progress_rev"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        rev3 > rev2,
        "Turn 2 ask must advance progress_rev immediately"
    );
    assert_eq!(herdr_child2["tokens"]["progress"], "T2 · working");

    // --- Part B: hc + real Node execution of `mods/patmat/main.js` ---
    let lead_hc = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")];
    let sp_c = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "sub-hc",
            "--name",
            "子HC",
            "--role",
            "reviewer",
            "--cwd",
            "/tmp",
            "--prompt",
            "Review PR diff.",
            "--json",
        ],
        &lead_hc,
    );
    assert_eq!(
        sp_c.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&sp_c.stderr)
    );
    let sp_c_json = parse_stdout_json(&sp_c);
    let child_c_id = sp_c_json["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_c_addr = sp_c_json["data"]["pane_id"].as_str().unwrap().to_string();

    let who_hc = sb.run_no_stdin(&["who", "--mine", "--json"], &lead_hc);
    assert_eq!(who_hc.status.code(), Some(0));
    let who_hc_json = parse_stdout_json(&who_hc);
    let hc_match = &who_hc_json["data"]["matches"][0];
    assert_eq!(hc_match["progress"]["instance_id"], child_c_id);
    assert_eq!(hc_match["progress"]["turn"], 1);
    assert_eq!(hc_match["progress"]["label"], "T1 · working");

    // Run `mods/patmat/main.js::extractProgress` in real Node against the exact `terminals.json`
    // written by the daemon via `hc label`, verifying 1-to-1 parity AND TTL expiration!
    let main_js = PeekSandbox::repo_root().join("mods/patmat/main.js");
    let terms_path = sb.mock_state.join("terminals.json");
    let js_driver = format!(
        r#"
import fs from "node:fs";
const src = fs.readFileSync(process.argv[1], "utf8");
const start = src.indexOf("const SHELL_RE =");
const end = src.indexOf("export default class PatMat");
if (start < 0 || end < 0) throw new Error("helper block not found");
const helpers = new Function(`${{src.slice(start, end)}}; return {{ extractProgress, isListedTerminal }};`)();
const terms = JSON.parse(fs.readFileSync(process.argv[2], "utf8")).result.terminals;
const child = terms.find((t) => t.address === process.argv[3]);
if (!child) throw new Error("child terminal missing");
const fresh = helpers.extractProgress(child.labels, Date.now(), {DOING_TTL_MS});
const expired = helpers.extractProgress(child.labels, Number(child.labels["patmat.progress_at"]) + {DOING_TTL_MS}, {DOING_TTL_MS});
process.stdout.write(JSON.stringify({{ listed: helpers.isListedTerminal(child), fresh, expired }}));
"#
    );
    let node_out = Command::new("node")
        .args(["--input-type=module", "-e", &js_driver])
        .arg(&main_js)
        .arg(&terms_path)
        .arg(&child_c_addr)
        .output()
        .expect("node must run mods/patmat/main.js parity check");
    assert!(
        node_out.status.success(),
        "node parity failed: {}",
        String::from_utf8_lossy(&node_out.stderr)
    );
    let js_res: Value = serde_json::from_slice(&node_out.stdout).unwrap();
    assert_eq!(js_res["listed"], true);
    assert_eq!(js_res["fresh"]["instanceId"], child_c_id);
    assert_eq!(js_res["fresh"]["turn"], 1);
    assert_eq!(js_res["fresh"]["label"], "T1 · working");
    assert_eq!(js_res["fresh"]["waitingOn"], "child");
    assert!(
        js_res["fresh"]["text"]
            .as_str()
            .unwrap()
            .contains("T1 · working")
    );
    assert!(
        js_res["fresh"]["text"]
            .as_str()
            .unwrap()
            .contains("wait:child")
    );
    assert!(
        js_res["expired"].is_null(),
        "expired progress label past DOING_TTL_MS must drop in mods/patmat/main.js"
    );
}

#[test]
fn ac2_peek_bounded_lines_blocking_location_ansi_honesty_and_zero_persistence_canary() {
    let sb = PeekSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.seed_herdr_two_peers();
    sb.seed_hc_two_peers();

    let canary = "PM_CANARY_PEEK_SECRET_8421_XYZ";

    // --- Part A: herdr (`supports_screen_ansi = true`) ---
    let lead_herdr = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "blk-h",
            "--name",
            "阻塞H",
            "--cwd",
            "/tmp",
            "--prompt",
            "Run migration.",
            "--json",
        ],
        &lead_herdr,
    );
    assert_eq!(sp.status.code(), Some(0));
    let sp_json = parse_stdout_json(&sp);
    let child_pane = sp_json["data"]["pane_id"].as_str().unwrap().to_string();

    // Mark child blocked on host and seed a 50-line ANSI screen with an approval modal + secret canary.
    let mut screen = String::new();
    for i in 1..=50 {
        screen.push_str(&format!("\x1b[32mlog line {i} {canary}\x1b[0m\n"));
    }
    screen.push_str(&format!("Do you want to run `deploy --token={canary}`?\n"));
    screen.push_str("› 1. Allow once\n");
    screen.push_str("  2. Allow for this session\n");
    screen.push_str("Enter to select · Esc to cancel\n");
    fs::write(sb.mock_state.join(format!("screen_{child_pane}")), &screen).unwrap();

    // Update mock herdr status to blocked.
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == child_pane {
            a["agent_status"] = json!("blocked");
        }
    }
    fs::write(
        sb.mock_state.join("agents.json"),
        serde_json::to_string(&agents_doc).unwrap(),
    )
    .unwrap();

    // 1. Default `patmat peek blk-h --json` -> 30 lines, truncated=true, ANSI stripped, approval modal located!
    let pk = sb.run_no_stdin(&["peek", "blk-h", "--json"], &lead_herdr);
    assert_eq!(
        pk.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&pk.stderr)
    );
    let pk_json = parse_stdout_json(&pk);
    let data = &pk_json["data"];
    assert_eq!(data["supports_screen_ansi"], true);
    assert_eq!(data["requested_lines"], 30);
    assert_eq!(data["returned_lines"], 30);
    assert_eq!(data["total_lines"], 54);
    assert_eq!(data["truncated"], true);
    assert_eq!(data["screen"]["prompt_kind"], "approval");
    assert_eq!(data["waiting_on"], "parent");
    assert_eq!(data["progress"]["label"], "T1 · blocked (approval)");
    assert_eq!(data["blocking"]["kind"], "approval");
    assert_eq!(data["blocking"]["requires_human"], false);
    assert_eq!(data["blocking"]["parent_answerable"], true);
    assert_eq!(data["blocking"]["location"], "bottom_modal");
    assert_eq!(data["blocking"]["line_start"], 27);
    assert_eq!(data["blocking"]["line_end"], 30);
    // Returned lines are stripped of ANSI escape codes.
    let first_line = data["lines"][0].as_str().unwrap();
    assert!(!first_line.contains('\x1b'));
    assert!(first_line.contains("log line 25"));

    // 2. Follow-up `who --mine --json` preserves `T1 · blocked (approval)` + `waiting_on = parent`!
    let who_after = sb.run_no_stdin(&["who", "--mine", "--json"], &lead_herdr);
    let who_after_json = parse_stdout_json(&who_after);
    assert_eq!(
        who_after_json["data"]["matches"][0]["progress"]["label"],
        "T1 · blocked (approval)"
    );
    assert_eq!(
        who_after_json["data"]["matches"][0]["progress"]["waiting_on"],
        "parent"
    );

    // 3. Explicit `--lines 5` returns 5 lines while STILL accurately classifying the approval modal!
    let pk5 = sb.run_no_stdin(&["peek", "blk-h", "--lines", "5", "--json"], &lead_herdr);
    assert_eq!(pk5.status.code(), Some(0));
    let pk5_json = parse_stdout_json(&pk5);
    assert_eq!(pk5_json["data"]["requested_lines"], 5);
    assert_eq!(pk5_json["data"]["returned_lines"], 5);
    assert_eq!(pk5_json["data"]["truncated"], true);
    assert_eq!(pk5_json["data"]["blocking"]["kind"], "approval");

    // 4. Out-of-bounds `--lines 0` and `--lines 201` rejected cleanly (exit 2) in CLI and MCP.
    let bad0 = sb.run_no_stdin(&["peek", "blk-h", "--lines", "0", "--json"], &lead_herdr);
    assert_eq!(bad0.status.code(), Some(2));
    let bad201 = sb.run_no_stdin(&["peek", "blk-h", "--lines", "201", "--json"], &lead_herdr);
    assert_eq!(bad201.status.code(), Some(2));
    let mcp_bad = sb.mcp_call(&lead_herdr, "peek", json!({"child": "blk-h", "lines": 201}));
    assert_eq!(mcp_bad["result"]["isError"], true);
    assert_eq!(
        mcp_bad["result"]["structuredContent"]["error"]["code"],
        "invalid_argument"
    );

    // 5. MCP `peek` succeeds with `PATMAT_MCP_LOG` enabled and never logs screen text.
    let mcp_log = sb._root.path().join("mcp.log");
    let mcp_log_str = mcp_log.to_string_lossy().into_owned();
    let lead_herdr_logged = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("PATMAT_MCP_LOG", mcp_log_str.as_str()),
    ];
    let mcp_ok = sb.mcp_call(
        &lead_herdr_logged,
        "peek",
        json!({"child": "blk-h", "lines": 10}),
    );
    assert_eq!(mcp_ok["result"]["isError"], false);
    assert_eq!(
        mcp_ok["result"]["structuredContent"]["data"]["returned_lines"],
        10
    );
    assert_eq!(
        mcp_ok["result"]["structuredContent"]["data"]["blocking"]["kind"],
        "approval"
    );

    // 6. Login dialog sets `requires_human = true`, `parent_answerable = false`, `waiting_on = user`.
    fs::write(
        sb.mock_state.join(format!("screen_{child_pane}")),
        format!("Authentication required ({canary})\nPlease sign in to continue\n"),
    )
    .unwrap();
    let pk_login = sb.run_no_stdin(&["peek", "blk-h", "--json"], &lead_herdr);
    assert_eq!(pk_login.status.code(), Some(0));
    let pk_login_json = parse_stdout_json(&pk_login);
    assert_eq!(pk_login_json["data"]["blocking"]["kind"], "login");
    assert_eq!(pk_login_json["data"]["blocking"]["requires_human"], true);
    assert_eq!(
        pk_login_json["data"]["blocking"]["parent_answerable"],
        false
    );
    assert_eq!(pk_login_json["data"]["waiting_on"], "user");
    assert_eq!(
        pk_login_json["data"]["progress"]["label"],
        "T1 · blocked (login)"
    );

    // --- Part B: hc (`supports_screen_ansi = false`) honest plain-text placeholder handling ---
    let lead_hc = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")];
    let sp_hc = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "hc-child",
            "--cwd",
            "/tmp",
            "--no-prompt",
            "--json",
        ],
        &lead_hc,
    );
    assert_eq!(sp_hc.status.code(), Some(0));
    let hc_addr = parse_stdout_json(&sp_hc)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.mock_state.join(format!("hc_screen_{hc_addr}")),
        format!("Previous output {canary}\n────────────────────\n› Ask Codex to do anything\n────────────────────\n"),
    )
    .unwrap();
    let pk_hc = sb.run_no_stdin(&["peek", "hc-child", "--json"], &lead_hc);
    assert_eq!(pk_hc.status.code(), Some(0));
    let pk_hc_json = parse_stdout_json(&pk_hc);
    assert_eq!(pk_hc_json["data"]["supports_screen_ansi"], false);
    assert_eq!(pk_hc_json["data"]["screen"]["has_placeholder"], true);
    assert_eq!(pk_hc_json["data"]["screen"]["input_state"], "unknown");
    assert!(
        pk_hc_json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("hc strips ANSI"))
    );

    // --- Part C: Hard zero-persistence verification (operations == 0, backup + full byte scan) ---
    sb.stop_daemon();
    {
        let store = Store::open(&sb.state_dir, 1_700_000_999_000).unwrap();
        let peek_ops: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE method = 'peek'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(peek_ops, 0, "peek MUST NEVER write to operations table");

        // Trigger a full SQLite backup file (`VACUUM INTO`) to verify backups stay 100% canary-free.
        let backup_dir = sb.state_dir.join("backups");
        fs::create_dir_all(&backup_dir).unwrap();
        let backup_path = backup_dir.join("verify-backup.sqlite3");
        let backup_str = backup_path.to_string_lossy().into_owned();
        store
            .connection()
            .execute("VACUUM INTO ?1", [backup_str.as_str()])
            .unwrap();
    }

    let state_hits = scan_dir_for_canary(&sb.state_dir, canary);
    assert!(
        state_hits.is_empty(),
        "screen canary leaked into persisted patmat state/SQLite/WAL/logs/backups: {state_hits:?}"
    );
    let mcp_log_content = fs::read_to_string(&mcp_log).unwrap_or_default();
    assert!(
        !mcp_log_content.contains(canary),
        "screen canary leaked into PATMAT_MCP_LOG!"
    );
}

#[test]
fn ac2_and_ac1_adr0006_peek_isolation_and_terminal_reuse_residue_scrub() {
    let sb = PeekSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.seed_herdr_two_peers();
    sb.seed_hc_two_peers();

    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let peer = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    // 1. Parent spawns child `sub-iso` with Turn 1.
    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "sub-iso",
            "--cwd",
            "/tmp",
            "--prompt",
            "Do task 1.",
            "--json",
        ],
        &lead,
    );
    assert_eq!(sp.status.code(), Some(0));
    let sp_json = parse_stdout_json(&sp);
    let child_pane = sp_json["data"]["pane_id"].as_str().unwrap().to_string();
    let child_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", child_pane.as_str())];

    // Project progress onto child pane via `who --mine`.
    let w = sb.run_no_stdin(&["who", "--mine", "--json"], &lead);
    assert_eq!(w.status.code(), Some(0));

    // 2. ADR 0006 isolation:
    //    - Non-parent peer cannot peek `sub-iso` -> NotParent (exit 9).
    let peer_peek_child = sb.run_no_stdin(&["peek", "sub-iso", "--json"], &peer);
    assert_eq!(peer_peek_child.status.code(), Some(9));
    assert_eq!(
        parse_stdout_json(&peer_peek_child)["error"]["code"],
        "not_parent"
    );

    //    - Parent cannot peek peer Main Agent or itself -> NotParent (exit 9).
    let lead_peek_peer = sb.run_no_stdin(&["peek", "peer", "--json"], &lead);
    assert_eq!(lead_peek_peer.status.code(), Some(9));
    assert_eq!(
        parse_stdout_json(&lead_peek_peer)["error"]["code"],
        "not_parent"
    );
    let lead_peek_self = sb.run_no_stdin(&["peek", "lead", "--json"], &lead);
    assert_eq!(lead_peek_self.status.code(), Some(9));

    //    - Sub-agent cannot peek its parent or peer -> NotAuthorized (exit 9).
    let child_peek_parent = sb.run_no_stdin(&["peek", "lead", "--json"], &child_env);
    assert_eq!(child_peek_parent.status.code(), Some(9));
    assert_eq!(
        parse_stdout_json(&child_peek_parent)["error"]["code"],
        "not_authorized"
    );

    //    - `patmat-manage` strictly retains 3 Phase 1 tools (no `peek`).
    let mgmt_names: Vec<String> = management_mcp_tools()
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(mgmt_names, vec!["list_agents", "ask_agent", "get_result"]);

    // 3. Terminal reuse residue scrub:
    //    Simulate pane `child_pane` being reused by a brand-new Main Agent (`sess-reused-main`)
    //    that STILL carries the previous sub-agent's stale `tokens` (`instance_id`, `progress`, `turn`).
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == child_pane {
            a["name"] = json!("reused-main");
            a["agent_status"] = json!("idle");
            a["terminal_id"] = json!("term_reused_999");
            a["agent_session"] = json!({
                "agent": "claude",
                "source": "herdr:claude",
                "kind": "id",
                "value": "sess-reused-main-999"
            });
            // Deliberately keep old `tokens.instance_id`, `tokens.progress`, `tokens.turn`, etc.!
            assert!(a["tokens"]["progress"].as_str().is_some());
        }
    }
    fs::write(
        sb.mock_state.join("agents.json"),
        serde_json::to_string(&agents_doc).unwrap(),
    )
    .unwrap();

    // Parent trying to peek old `sub-iso` MUST fail with TargetGone (exit 6) and NEVER read the new Main Agent's screen!
    fs::write(
        sb.mock_state.join(format!("screen_{child_pane}")),
        "NEW_MAIN_AGENT_PRIVATE_SCREEN\n",
    )
    .unwrap();
    let peek_reused = sb.run_no_stdin(&["peek", "sub-iso", "--json"], &lead);
    assert_eq!(peek_reused.status.code(), Some(6));
    assert_eq!(
        parse_stdout_json(&peek_reused)["error"]["code"],
        "target_gone"
    );
    assert!(
        !String::from_utf8_lossy(&peek_reused.stdout).contains("NEW_MAIN_AGENT_PRIVATE_SCREEN")
    );

    // Running `who` immediately reconciles the reused pane as a new Main Agent AND scrubs all stale
    // progress tokens from the host so neither `who` nor the sidebar shows ghost sub-agent progress!
    let who_scrub = sb.run_no_stdin(&["who", "--json"], &lead);
    assert_eq!(who_scrub.status.code(), Some(0));
    let who_arr = parse_stdout_json(&who_scrub);
    let reused_entry = who_arr
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == child_pane)
        .unwrap();
    assert!(reused_entry["tokens"].get("progress").is_none());
    assert!(reused_entry["tokens"].get("turn").is_none());
    assert!(reused_entry["tokens"].get("instance_id").is_none());

    // Confirm scrubbed on the host's persisted `agents.json` too.
    let persisted_agents: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    let host_reused = persisted_agents["result"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == child_pane)
        .unwrap();
    assert!(host_reused["tokens"].get("progress").is_none());
    assert!(host_reused["tokens"].get("progress_rev").is_none());
    assert!(host_reused["tokens"].get("instance_id").is_none());

    // 4. Same terminal-reuse residue scrub on `hc` (`patmat.*` labels):
    let lead_hc = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")];
    let sp_hc = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "hc-iso",
            "--cwd",
            "/tmp",
            "--prompt",
            "hc task 1",
            "--json",
        ],
        &lead_hc,
    );
    assert_eq!(sp_hc.status.code(), Some(0));
    let hc_addr = parse_stdout_json(&sp_hc)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        sb.run_no_stdin(&["who", "--mine", "--json"], &lead_hc)
            .status
            .code(),
        Some(0)
    );
    // Replace terminal `hc_addr` with a brand-new Main Agent (new pid/created_ms, parent=null)
    // while deliberately keeping the old sub-agent's `patmat.progress*` labels!
    let mut terms_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("terminals.json")).unwrap())
            .unwrap();
    for t in terms_doc["result"]["terminals"].as_array_mut().unwrap() {
        if t["address"] == hc_addr {
            assert!(t["labels"]["patmat.progress"].as_str().is_some());
            t["pid"] = json!(98765);
            t["created_ms"] = json!(1700000999999i64);
            t["parent"] = Value::Null;
            t["program"]["pid"] = json!(98765);
            t["foreground"]["pid"] = json!(98765);
            t["status"]["state"] = json!("idle");
            t["labels"]["patmat.name"] = json!("hc-reused-main");
        }
    }
    fs::write(
        sb.mock_state.join("terminals.json"),
        serde_json::to_string(&terms_doc).unwrap(),
    )
    .unwrap();

    // `who` scrubs stale `patmat.progress*` labels from `terminals.json`!
    assert_eq!(
        sb.run_no_stdin(&["who", "--json"], &lead_hc).status.code(),
        Some(0)
    );
    let terms_after: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("terminals.json")).unwrap())
            .unwrap();
    let reused_term = terms_after["result"]["terminals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["address"] == hc_addr)
        .unwrap();
    assert!(reused_term["labels"].get("patmat.progress").is_none());
    assert!(reused_term["labels"].get("patmat.progress_rev").is_none());
    assert!(reused_term["labels"].get("patmat.instance_id").is_none());
    assert!(reused_term["labels"].get("patmat.turn").is_none());
}

#[test]
fn ac3_blocked_child_does_not_block_sibling_and_closed_session_turns_never_crosstalk() {
    let sb = PeekSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.seed_herdr_two_peers();

    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    // 1. Spawn two children: `child-blk` (blocked) and `child-ok` (healthy).
    let sp_blk = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "child-blk",
            "--cwd",
            "/tmp",
            "--prompt",
            "Blocked work.",
            "--json",
        ],
        &lead,
    );
    assert_eq!(sp_blk.status.code(), Some(0));
    let blk_pane = parse_stdout_json(&sp_blk)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Put `child-blk` into blocked approval state.
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == blk_pane {
            a["agent_status"] = json!("blocked");
        }
    }
    fs::write(
        sb.mock_state.join("agents.json"),
        serde_json::to_string(&agents_doc).unwrap(),
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("screen_{blk_pane}")),
        "Do you want to run `rm -f tmp`?\n› 1. Allow once\n  2. Deny\nEnter to select\n",
    )
    .unwrap();

    // Confirm `child-blk` is blocked via `peek`.
    let pk_blk = sb.run_no_stdin(&["peek", "child-blk", "--json"], &lead);
    assert_eq!(pk_blk.status.code(), Some(0));
    assert_eq!(
        parse_stdout_json(&pk_blk)["data"]["blocking"]["kind"],
        "approval"
    );

    // 2. While `child-blk` remains blocked, spawn `child-ok`, complete Turn 1 AND Turn 2!
    let sp_ok1 = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "child-ok",
            "--cwd",
            "/tmp",
            "--prompt",
            "Sibling turn 1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(sp_ok1.status.code(), Some(0));
    let sp_ok1_json = parse_stdout_json(&sp_ok1);
    let ok_old_id = sp_ok1_json["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ok_old_pane = sp_ok1_json["data"]["pane_id"].as_str().unwrap().to_string();
    let ok_t1_ask = sp_ok1_json["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ok_old_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", ok_old_pane.as_str())];
    assert_eq!(
        sb.run_with_stdin(&["reply", &ok_t1_ask], &ok_old_env, "old-session-turn-1")
            .status
            .code(),
        Some(0)
    );

    // Helper to mark `child-ok` idle before starting Turn 2 / before dismissing cleanly.
    let set_ok_old_idle = || {
        let mut agents_doc: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
                .unwrap();
        for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == ok_old_pane {
                a["agent_status"] = json!("idle");
            }
        }
        fs::write(
            sb.mock_state.join("agents.json"),
            serde_json::to_string(&agents_doc).unwrap(),
        )
        .unwrap();
    };

    // Send Turn 2 to `child-ok` (now idle after replying to Turn 1) and reply.
    set_ok_old_idle();
    let ask_t2 = sb.run_with_stdin(&["ask", "child-ok", "--json"], &lead, "Sibling turn 2");
    assert_eq!(ask_t2.status.code(), Some(0));
    let ok_t2_ask = parse_stdout_json(&ask_t2)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        sb.run_with_stdin(&["reply", &ok_t2_ask], &ok_old_env, "old-session-turn-2")
            .status
            .code(),
        Some(0)
    );

    // Set `child-ok` idle so `dismiss` succeeds cleanly without `--force`.
    set_ok_old_idle();

    // 3. Dismiss `child-ok` (`ok_old_id`), then spawn a brand-new `child-ok` (`ok_new_id`) with the
    //    EXACT SAME NAME and complete its own Turn 1!
    let dis = sb.run_no_stdin(&["dismiss", "child-ok"], &lead);
    assert_eq!(
        dis.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dis.stderr)
    );

    let sp_ok2 = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "child-ok",
            "--cwd",
            "/tmp",
            "--prompt",
            "New session turn 1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(sp_ok2.status.code(), Some(0));
    let sp_ok2_json = parse_stdout_json(&sp_ok2);
    let ok_new_id = sp_ok2_json["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ok_new_pane = sp_ok2_json["data"]["pane_id"].as_str().unwrap().to_string();
    let ok_new_ask = sp_ok2_json["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(ok_old_id, ok_new_id);

    let ok_new_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", ok_new_pane.as_str())];
    assert_eq!(
        sb.run_with_stdin(&["reply", &ok_new_ask], &ok_new_env, "new-session-turn-1")
            .status
            .code(),
        Some(0)
    );

    // 4. Ambiguous name selector fails closed with AmbiguousTarget (exit 5), while explicit
    //    instance_id + --turn N retrieves every preserved turn with ZERO cross-talk!
    let amb = sb.run_no_stdin(&["result", "--child", "child-ok", "--json"], &lead);
    assert_eq!(amb.status.code(), Some(5));
    assert_eq!(parse_stdout_json(&amb)["error"]["code"], "ambiguous_target");

    let r_old_t1 = sb.run_no_stdin(
        &[
            "result",
            "--child",
            &ok_old_id,
            "--turn",
            "1",
            "--body-only",
        ],
        &lead,
    );
    assert_eq!(r_old_t1.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&r_old_t1.stdout).trim(),
        "old-session-turn-1"
    );

    let r_old_t2 = sb.run_no_stdin(
        &[
            "result",
            "--child",
            &ok_old_id,
            "--turn",
            "2",
            "--body-only",
        ],
        &lead,
    );
    assert_eq!(r_old_t2.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&r_old_t2.stdout).trim(),
        "old-session-turn-2"
    );

    let r_new_t1 = sb.run_no_stdin(
        &[
            "result",
            "--child",
            &ok_new_id,
            "--turn",
            "1",
            "--body-only",
        ],
        &lead,
    );
    assert_eq!(r_new_t1.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&r_new_t1.stdout).trim(),
        "new-session-turn-1"
    );
}

#[test]
fn capability_fail_closed_for_peek_and_doctor_legacy_herdr_sidebar_migration() {
    let sb = PeekSandbox::new();
    sb.install_mock_herdr();
    sb.seed_herdr_two_peers();

    // --- Part A: Legacy daemon lacking `peek.progress.v1` fails closed BEFORE sending `peek` ---
    let legacy_caps: Vec<String> = DAEMON_CAPABILITIES
        .iter()
        .copied()
        .filter(|&c| c != capability::PEEK_AND_PROGRESS_V1)
        .map(str::to_string)
        .collect();
    let listener = UnixListener::bind(&sb.socket_path).unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let peek_seen = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_flag);
    let peek_bg = Arc::clone(&peek_seen);
    let srv = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop_bg.load(Ordering::SeqCst) && Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut writer = BufWriter::new(stream);
                    while let Ok(Some(frame)) = read_frame(&mut reader, MAX_FRAME_BYTES) {
                        let req = parse_request(&frame).unwrap();
                        if req.method == "hello" {
                            let res = HelloResult {
                                proto: PROTO_VERSION,
                                daemon_version: "0.1.0-pre28".into(),
                                schema_version: 2,
                                daemon_id: "d_legacy".into(),
                                pid: std::process::id(),
                                max_frame_bytes: MAX_FRAME_BYTES,
                                build_revision: None,
                                daemon_executable: None,
                                daemon_binary_sha256: None,
                                capabilities: legacy_caps.clone(),
                            };
                            let resp = RpcResponse::ok(req.id, serde_json::to_value(res).unwrap());
                            write_frame(&mut writer, &serde_json::to_vec(&resp).unwrap()).unwrap();
                        } else {
                            if req.method == "peek" {
                                peek_bg.store(true, Ordering::SeqCst);
                            }
                            let resp = RpcResponse::err(
                                req.id,
                                RpcError::new(rpc_code::UNKNOWN_METHOD, "unexpected method"),
                            );
                            write_frame(&mut writer, &serde_json::to_vec(&resp).unwrap()).unwrap();
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let cli_out = sb.run_no_stdin(&["peek", "sub-1", "--json"], &lead);
    assert_eq!(cli_out.status.code(), Some(12));
    assert_eq!(
        parse_stdout_json(&cli_out)["error"]["code"],
        "daemon_capability_unsupported"
    );
    let mcp_out = sb.mcp_call(&lead, "peek", json!({"child": "sub-1"}));
    assert_eq!(mcp_out["result"]["isError"], true);
    assert_eq!(
        mcp_out["result"]["structuredContent"]["error"]["code"],
        "daemon_capability_unsupported"
    );
    assert!(
        !peek_seen.load(Ordering::SeqCst),
        "client must fail closed before sending peek RPC to pre-#28 daemon"
    );

    stop_flag.store(true, Ordering::SeqCst);
    let _ = UnixStream::connect(&sb.socket_path);
    srv.join().unwrap();
    let _ = fs::remove_file(&sb.socket_path);

    // --- Part B: `doctor` legacy `herdr` sidebar detection & migration hints ---
    write_exec(
        &sb.bin_dir.join("patmat"),
        "#!/usr/bin/env bash\nVERSION=\"0.1.0\"\nexit 0\n",
    );
    let herdr_cfg_dir = sb.home_dir.join(".config/herdr");
    fs::create_dir_all(&herdr_cfg_dir).unwrap();
    let herdr_cfg = herdr_cfg_dir.join("config.toml");

    // 1. Legacy Phase 1 default sidebar (missing $progress) -> non-blocking Warn (`sidebar_legacy`).
    fs::write(
        &herdr_cfg,
        "[ui.sidebar.agents]\nrows = [\n  [\"state_icon\", { token = \"$short\", bold = true }, { token = \"workspace\", bold = false }, \"machine\"],\n  [\"agent\", \"$role\"],\n  [\"$doing\"],\n]\n",
    )
    .unwrap();
    let d1 = sb.run_no_stdin(&["doctor", "--no-start", "--json"], &[]);
    assert_eq!(d1.status.code(), Some(0));
    let d1_json = parse_stdout_json(&d1);
    let sb1 = d1_json["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["layer"] == "install" && c["component"] == "herdr_sidebar")
        .unwrap();
    assert_eq!(sb1["status"], "warn");
    assert_eq!(sb1["code"], "sidebar_legacy");
    assert_eq!(sb1["reason"], "missing_progress_token");
    assert!(sb1["next_step"].as_str().unwrap().contains("$progress"));

    // 2. Deprecated `[sidebar.agents]` without `[ui.sidebar.agents]` -> Fail (`sidebar_legacy_section`).
    fs::write(&herdr_cfg, "[sidebar.agents]\nrows = [[\"$short\"]]\n").unwrap();
    let d2 = sb.run_no_stdin(&["doctor", "--no-start", "--json"], &[]);
    assert_eq!(d2.status.code(), Some(1));
    let d2_json = parse_stdout_json(&d2);
    let sb2 = d2_json["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["layer"] == "install" && c["component"] == "herdr_sidebar")
        .unwrap();
    assert_eq!(sb2["status"], "fail");
    assert_eq!(sb2["code"], "sidebar_legacy_section");

    // 3. `[ui.sidebar.agents]` with legacy `$patmat.*` token -> Warn (`sidebar_legacy_remnant`).
    fs::write(
        &herdr_cfg,
        "[ui.sidebar.agents]\nrows = [[\"$short\", \"$role\", \"$doing\", \"$patmat.progress\"]]\n",
    )
    .unwrap();
    let d3 = sb.run_no_stdin(&["doctor", "--no-start", "--json"], &[]);
    assert_eq!(d3.status.code(), Some(0));
    let d3_json = parse_stdout_json(&d3);
    let sb3 = d3_json["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["layer"] == "install" && c["component"] == "herdr_sidebar")
        .unwrap();
    assert_eq!(sb3["status"], "warn");
    assert_eq!(sb3["code"], "sidebar_legacy_remnant");

    // 4. Full Phase 2 `[ui.sidebar.agents]` with `$progress` -> Pass!
    fs::write(
        &herdr_cfg,
        "[ui.sidebar.agents]\nrows = [\n  [\"state_icon\", { token = \"$short\", bold = true }, { token = \"workspace\", bold = false }, \"machine\"],\n  [\"agent\", \"$role\"],\n  [\"$progress\", \"$doing\"],\n]\n",
    )
    .unwrap();
    let d4 = sb.run_no_stdin(&["doctor", "--no-start", "--json"], &[]);
    assert_eq!(d4.status.code(), Some(0));
    let d4_json = parse_stdout_json(&d4);
    let sb4 = d4_json["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["layer"] == "install" && c["component"] == "herdr_sidebar")
        .unwrap();
    assert_eq!(sb4["status"], "pass");
}

#[test]
fn verifier_r1_regression_all_five_findings() {
    // -------------------------------------------------------------------------
    // R1-5 (#33 alignment): `patmat peek --help` / `-h` works passively (exit 0)
    // and top-level `patmat help` lists `peek`.
    // -------------------------------------------------------------------------
    let sb_help = PeekSandbox::new();
    for flag in &["--help", "-h"] {
        let out = sb_help.run_no_stdin(&["peek", flag], &[]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "patmat peek {flag} must exit 0: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("usage: patmat peek <child>"));
        assert!(text.contains("--lines N"));
        assert!(text.contains("never persists screen text"));
        assert!(text.contains("Common failures:"));
    }
    let top_help = sb_help.run_no_stdin(&["help"], &[]);
    assert_eq!(top_help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&top_help.stdout).contains("peek"));

    // -------------------------------------------------------------------------
    // R1-1 [P0], R1-2 [P1], R1-3 [P1] on herdr:
    //   1. Raw IPC `hello(manage_mcp | manage_cli)` + `peek` with forged parent caller claims
    //      MUST be rejected fail-closed (`not_authorized`, exit 9, stage `auth`, 0 screen reads).
    //   2. `me --json` immediately after child `reply` MUST reflect fresh `T1 · answered`
    //      (never stuck at stale `T1 · working` or `T1 · blocked (approval)`).
    //   3. `who --json` MUST scrub leftover sub-agent progress tokens even from an unverified
    //      Main Agent pane (`meta.instance_id == None`, e.g. pre-Turn-1 `codex` without `agent_session`).
    // -------------------------------------------------------------------------
    let sb = PeekSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.seed_herdr_two_peers();
    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--name",
            "复核子",
            "--full-name",
            "r1-child",
            "--role",
            "r1 check",
            "--prompt",
            "Run R1 checks",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        sp.status.code(),
        Some(0),
        "spawn failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_data = parse_stdout_json(&sp)["data"].clone();
    let child_pane = sp_data["pane_id"].as_str().unwrap().to_string();
    let ask_id = sp_data["initial_ask_id"].as_str().unwrap().to_string();

    // Seed secret screen content on child pane for R1-1 canary check.
    let mgmt_canary = "SECRET_R1_MGMT_PEEK_CANARY_DO_NOT_LEAK";
    fs::write(
        sb.mock_state.join(format!("screen_{child_pane}")),
        format!("Working on {mgmt_canary}\nDo you want to run command?\n1. Yes\n2. No\n"),
    )
    .unwrap();

    // Sync `who --mine` so `T1 · working` is persisted in `card_projections`.
    let w1 = sb.run_no_stdin(&["who", "--mine", "--json"], &lead);
    assert_eq!(w1.status.code(), Some(0));

    // Mark child blocked on host and run legitimate parent `peek` so `T1 · blocked (approval)` is stored.
    {
        let mut doc: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
                .unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == child_pane {
                a["agent_status"] = json!("blocked");
            }
        }
        fs::write(
            sb.mock_state.join("agents.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
    }
    let parent_peek = sb.run_no_stdin(&["peek", "r1-child", "--json"], &lead);
    assert_eq!(parent_peek.status.code(), Some(0));
    assert_eq!(
        parse_stdout_json(&parent_peek)["data"]["progress"]["label"],
        "T1 · blocked (approval)"
    );

    // R1-1 [P0]: Connect directly to daemon Unix socket as `manage_mcp` AND `manage_cli`,
    // send `method: "peek"` with forged parent caller claims -> MUST fail closed (`not_authorized`).
    let _ = fs::write(sb.mock_state.join("herdr.log"), "");
    for mgmt_kind in &["manage_mcp", "manage_cli"] {
        let stream = UnixStream::connect(&sb.socket_path).expect("connect daemon socket");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = BufWriter::new(stream);

        let hello_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hello",
            "params": {
                "proto": PROTO_VERSION,
                "client_version": "0.1.0",
                "client_kind": mgmt_kind
            }
        });
        write_frame(&mut writer, &serde_json::to_vec(&hello_req).unwrap()).unwrap();
        let hello_frame = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
        let hello_resp: Value = serde_json::from_slice(&hello_frame).unwrap();
        assert!(
            hello_resp.get("result").is_some(),
            "hello for {mgmt_kind} failed: {hello_resp}"
        );

        let peek_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "peek",
            "params": {
                "caller": {
                    "host": "herdr",
                    "herdr_env": true,
                    "herdr_pane_id": "w1:p1",
                    "herdr_socket_path": null
                },
                "args": {
                    "child": "r1-child",
                    "lines": 30
                }
            }
        });
        write_frame(&mut writer, &serde_json::to_vec(&peek_req).unwrap()).unwrap();
        let resp_frame = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
        let resp_str = String::from_utf8_lossy(&resp_frame);
        assert!(
            !resp_str.contains(mgmt_canary),
            "management client {mgmt_kind} MUST NOT receive any screen canary: {resp_str}"
        );
        let resp: Value = serde_json::from_slice(&resp_frame).unwrap();
        assert!(
            resp.get("result").is_none(),
            "management client {mgmt_kind} peek must not succeed: {resp}"
        );
        assert_eq!(resp["error"]["data"]["code"], "not_authorized");
        assert_eq!(resp["error"]["data"]["exit_code"], 9);
        assert_eq!(resp["error"]["data"]["stage"], "auth");
    }
    let herdr_log_after_mgmt =
        fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    assert!(
        !herdr_log_after_mgmt.contains("agent read"),
        "rejected management peek must NOT invoke `herdr agent read`: {herdr_log_after_mgmt}"
    );

    // R1-2 [P1]: Child becomes idle and replies to Turn 1 -> IMMEDIATELY call `patmat me --json`
    // (before any `who` call) and verify `progress.label` is `"T1 · answered"` (NOT stale blocked/working!).
    {
        let mut doc: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
                .unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == child_pane {
                a["agent_status"] = json!("idle");
            }
        }
        fs::write(
            sb.mock_state.join("agents.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
    }
    let child_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", child_pane.as_str())];
    let rep = sb.run_with_stdin(&["reply", &ask_id, "--json"], &child_env, "R1 turn 1 done");
    assert_eq!(
        rep.status.code(),
        Some(0),
        "reply failed: {}",
        String::from_utf8_lossy(&rep.stderr)
    );
    let me_out = sb.run_no_stdin(&["me", "--json"], &lead);
    assert_eq!(me_out.status.code(), Some(0));
    let me_json = parse_stdout_json(&me_out);
    let me_child = me_json["data"]["children"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["pane_id"] == child_pane)
        .expect("child present in me --json");
    assert_eq!(me_child["progress"]["turn_state"], "closed");
    assert_eq!(me_child["progress"]["terminal_outcome"], "answered");
    assert_eq!(me_child["progress"]["waiting_on"], "none");
    assert_eq!(
        me_child["progress"]["label"], "T1 · answered",
        "me --json must compute fresh label instead of returning stale prev label: {me_child}"
    );

    // R1-3 [P1]: Add an unverified Main Agent pane (`w1:p9`, pre-Turn-1 `codex` with NO `agent_session`,
    // so `meta.instance_id == None`) carrying leftover sub-agent progress tokens -> `who --json` MUST
    // scrub them both from `who` output and on the host!
    {
        let mut doc: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
                .unwrap();
        doc["result"]["agents"].as_array_mut().unwrap().push(json!({
            "pane_id": "w1:p9",
            "name": "fresh-codex",
            "agent": "codex",
            "agent_status": "idle",
            "cwd": "/tmp/fresh-codex",
            "terminal_id": "term_p9",
            "state_change_seq": 1,
            "agent_session": null,
            "tokens": {
                "name": "fresh-codex",
                "short": "新主",
                "role": "unverified main",
                "instance_id": "i_dead_subagent",
                "turn": "3",
                "progress_rev": "7",
                "progress_at": "1700000000000",
                "progress": "T3 · working",
                "turn_state": "active",
                "waiting_on": "child"
            }
        }));
        fs::write(
            sb.mock_state.join("agents.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
    }
    let who_after_unverified = sb.run_no_stdin(&["who", "--json"], &lead);
    assert_eq!(who_after_unverified.status.code(), Some(0));
    let who_arr = parse_stdout_json(&who_after_unverified);
    let p9_in_who = who_arr
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == "w1:p9")
        .expect("unverified codex w1:p9 present in who --json");
    for k in &[
        "instance_id",
        "turn",
        "progress_rev",
        "progress_at",
        "progress",
        "turn_state",
        "waiting_on",
    ] {
        assert!(
            p9_in_who["tokens"].get(*k).is_none(),
            "stale token {k} leaked in who --json for unverified pane w1:p9: {p9_in_who}"
        );
    }
    let agents_after_scrub: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    let p9_on_host = agents_after_scrub["result"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == "w1:p9")
        .unwrap();
    assert!(
        p9_on_host["tokens"].get("progress").is_none()
            && p9_on_host["tokens"].get("instance_id").is_none(),
        "stale sub-agent progress tokens must be cleared on host for unverified pane w1:p9: {p9_on_host}"
    );
    assert_eq!(p9_on_host["tokens"]["short"], "新主");

    // -------------------------------------------------------------------------
    // R1-4 [P1] on hc: DOING_TTL_MS (6h) heartbeat renewal for active turns AND
    // consistent zero-loop hiding/cleanup for expired closed turns.
    // -------------------------------------------------------------------------
    let sb_hc = PeekSandbox::new();
    sb_hc.install_dummy_cli("claude");
    sb_hc.install_mock_hc();
    sb_hc.seed_hc_two_peers();
    let hc_lead = [("HC_TERMINAL_ID", "t1")];

    let hc_sp = sb_hc.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--name",
            "长活子",
            "--full-name",
            "hc-ttl-child",
            "--role",
            "long task",
            "--prompt",
            "Run 7h task",
            "--json",
        ],
        &hc_lead,
    );
    assert_eq!(
        hc_sp.status.code(),
        Some(0),
        "hc spawn failed: {}",
        String::from_utf8_lossy(&hc_sp.stderr)
    );
    let hc_sp_data = parse_stdout_json(&hc_sp)["data"].clone();
    let hc_child_id = hc_sp_data["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let hc_child_pane = hc_sp_data["pane_id"].as_str().unwrap().to_string();
    let hc_ask_id = hc_sp_data["initial_ask_id"].as_str().unwrap().to_string();

    // Initial `who --mine` establishes projection rev >= 1.
    let hc_w0 = sb_hc.run_no_stdin(&["who", "--mine", "--json"], &hc_lead);
    assert_eq!(hc_w0.status.code(), Some(0));
    let rev_before = parse_stdout_json(&hc_w0)["data"]["matches"][0]["progress"]["revision"]
        .as_i64()
        .unwrap();

    // Part 4a: Backdate active turn's `card_projections.updated_at` and `hc` `patmat.progress_at`
    // to 7 hours ago (past DOING_TTL_MS).
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let seven_hours_ago = now_ms - DOING_TTL_MS - 3_600_000;
    {
        let store = Store::open(&sb_hc.state_dir, now_ms).unwrap();
        store
            .connection()
            .execute(
                "UPDATE card_projections SET updated_at = ?1 WHERE instance_id = ?2",
                rusqlite_params_i64_str(seven_hours_ago, &hc_child_id),
            )
            .unwrap();
    }
    {
        let mut doc: Value = serde_json::from_str(
            &fs::read_to_string(sb_hc.mock_state.join("terminals.json")).unwrap(),
        )
        .unwrap();
        for t in doc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"] == hc_child_pane {
                t["labels"]["patmat.progress_at"] = json!(seven_hours_ago.to_string());
            }
        }
        fs::write(
            sb_hc.mock_state.join("terminals.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
    }
    let _ = fs::write(sb_hc.mock_state.join("hc.log"), "");

    // Run `who --mine --json` 3 consecutive times!
    let mut last_who = Value::Null;
    for _ in 0..3 {
        let out = sb_hc.run_no_stdin(&["who", "--mine", "--json"], &hc_lead);
        assert_eq!(out.status.code(), Some(0));
        last_who = parse_stdout_json(&out);
    }
    let hc_log_active = fs::read_to_string(sb_hc.mock_state.join("hc.log")).unwrap_or_default();
    let label_calls_active = hc_log_active
        .lines()
        .filter(|l| l.starts_with(&format!("label {hc_child_pane} ")))
        .count();
    assert_eq!(
        label_calls_active, 1,
        "expired active turn must renew ONCE and then stop writing (no 3x write loop): {hc_log_active}"
    );
    let renewed_proj = &last_who["data"]["matches"][0]["progress"];
    assert_eq!(renewed_proj["label"], "T1 · working");
    assert!(
        renewed_proj["revision"].as_i64().unwrap() > rev_before,
        "heartbeat renewal must increment revision monotonically: {renewed_proj}"
    );
    assert!(
        renewed_proj["updated_at"].as_i64().unwrap() > now_ms - 60_000,
        "heartbeat renewal must refresh updated_at: {renewed_proj}"
    );
    // Verify real `mods/patmat/main.js` sees the renewed live progress on hc!
    let main_js_path = PeekSandbox::repo_root().join("mods/patmat/main.js");
    let terms_path = sb_hc.mock_state.join("terminals.json");
    let node_active = Command::new("node")
        .arg("-e")
        .arg(format!(
            r#"
const fs = require("fs");
const src = fs.readFileSync({js_path:?}, "utf8");
const start = src.indexOf("const SHELL_RE =");
const end = src.indexOf("export default class PatMat");
const helpers = new Function(src.slice(start, end) + "\nreturn {{ extractProgress }};")();
const doc = JSON.parse(fs.readFileSync({terms_path:?}, "utf8"));
const child = doc.result.terminals.find((t) => t.address === {child_pane:?});
const res = helpers.extractProgress(child.labels, Date.now(), {DOING_TTL_MS});
console.log(JSON.stringify(res));
"#,
            js_path = main_js_path.to_string_lossy(),
            terms_path = terms_path.to_string_lossy(),
            child_pane = hc_child_pane,
        ))
        .output()
        .expect("run node main.js active renewal check");
    assert!(node_active.status.success());
    let node_active_json: Value = serde_json::from_slice(&node_active.stdout).unwrap();
    assert_eq!(
        node_active_json["label"], "T1 · working",
        "renewed active sub-agent progress must stay visible in mods/patmat/main.js: {node_active_json}"
    );

    // Part 4b: Close Turn 1 (child replies and becomes idle), sync `T1 · answered`, then backdate
    // closed turn's `card_projections.updated_at`, `managed_turns.closed_at`, and `patmat.progress_at`
    // past DOING_TTL_MS (7h ago). Run `who --mine --json` 3 times -> AT MOST 1 clear call, 0 loops,
    // and consistent hiding across `who --mine`, `who --json`, `me --json`, and `mods/patmat/main.js`!
    {
        let mut doc: Value = serde_json::from_str(
            &fs::read_to_string(sb_hc.mock_state.join("terminals.json")).unwrap(),
        )
        .unwrap();
        for t in doc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"] == hc_child_pane {
                t["status"]["state"] = json!("idle");
            }
        }
        fs::write(
            sb_hc.mock_state.join("terminals.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
    }
    let hc_child_env = [("HC_TERMINAL_ID", hc_child_pane.as_str())];
    let hc_rep = sb_hc.run_with_stdin(&["reply", &hc_ask_id, "--json"], &hc_child_env, "done 7h");
    assert_eq!(hc_rep.status.code(), Some(0));
    let hc_w_closed = sb_hc.run_no_stdin(&["who", "--mine", "--json"], &hc_lead);
    assert_eq!(hc_w_closed.status.code(), Some(0));
    assert_eq!(
        parse_stdout_json(&hc_w_closed)["data"]["matches"][0]["progress"]["label"],
        "T1 · answered"
    );

    {
        let store = Store::open(&sb_hc.state_dir, now_ms).unwrap();
        store
            .connection()
            .execute(
                "UPDATE card_projections SET updated_at = ?1 WHERE instance_id = ?2",
                rusqlite_params_i64_str(seven_hours_ago, &hc_child_id),
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE managed_turns SET closed_at = ?1 WHERE child_instance_id = ?2",
                rusqlite_params_i64_str(seven_hours_ago, &hc_child_id),
            )
            .unwrap();
    }
    {
        let mut doc: Value = serde_json::from_str(
            &fs::read_to_string(sb_hc.mock_state.join("terminals.json")).unwrap(),
        )
        .unwrap();
        for t in doc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"] == hc_child_pane {
                t["labels"]["patmat.progress_at"] = json!(seven_hours_ago.to_string());
            }
        }
        fs::write(
            sb_hc.mock_state.join("terminals.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
    }
    let _ = fs::write(sb_hc.mock_state.join("hc.log"), "");

    let mut last_closed_who = Value::Null;
    for _ in 0..3 {
        let out = sb_hc.run_no_stdin(&["who", "--mine", "--json"], &hc_lead);
        assert_eq!(out.status.code(), Some(0));
        last_closed_who = parse_stdout_json(&out);
    }
    let hc_log_closed = fs::read_to_string(sb_hc.mock_state.join("hc.log")).unwrap_or_default();
    let label_calls_closed = hc_log_closed
        .lines()
        .filter(|l| l.starts_with(&format!("label {hc_child_pane} ")))
        .count();
    assert!(
        label_calls_closed <= 1,
        "expired closed turn must NEVER loop writing to hc (expected <=1 clear call, got {label_calls_closed}): {hc_log_closed}"
    );
    assert!(
        last_closed_who["data"]["matches"][0]
            .get("progress")
            .is_none_or(Value::is_null),
        "expired closed turn must be hidden in who --mine --json: {last_closed_who}"
    );
    let hc_raw_who = sb_hc.run_no_stdin(&["who", "--json"], &hc_lead);
    assert_eq!(hc_raw_who.status.code(), Some(0));
    let hc_raw_child = parse_stdout_json(&hc_raw_who)
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == hc_child_pane)
        .unwrap()
        .clone();
    assert!(
        hc_raw_child["tokens"].get("progress").is_none(),
        "expired closed turn must not expose tokens.progress in who --json: {hc_raw_child}"
    );
    let hc_me_closed = sb_hc.run_no_stdin(&["me", "--json"], &hc_lead);
    assert_eq!(hc_me_closed.status.code(), Some(0));
    let hc_me_child = parse_stdout_json(&hc_me_closed)["data"]["children"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["pane_id"] == hc_child_pane)
        .unwrap()
        .clone();
    assert!(
        hc_me_child.get("progress").is_none_or(Value::is_null),
        "expired closed turn must be consistently hidden in me --json: {hc_me_child}"
    );
    let node_closed = Command::new("node")
        .arg("-e")
        .arg(format!(
            r#"
const fs = require("fs");
const src = fs.readFileSync({js_path:?}, "utf8");
const start = src.indexOf("const SHELL_RE =");
const end = src.indexOf("export default class PatMat");
const helpers = new Function(src.slice(start, end) + "\nreturn {{ extractProgress }};")();
const doc = JSON.parse(fs.readFileSync({terms_path:?}, "utf8"));
const child = doc.result.terminals.find((t) => t.address === {child_pane:?});
const res = helpers.extractProgress(child.labels, Date.now(), {DOING_TTL_MS});
console.log(JSON.stringify(res));
"#,
            js_path = main_js_path.to_string_lossy(),
            terms_path = terms_path.to_string_lossy(),
            child_pane = hc_child_pane,
        ))
        .output()
        .expect("run node main.js closed expiry check");
    assert!(node_closed.status.success());
    let node_closed_json: Value = serde_json::from_slice(&node_closed.stdout).unwrap();
    assert!(
        node_closed_json.is_null(),
        "expired closed turn must be hidden in mods/patmat/main.js: {node_closed_json}"
    );
}

#[test]
fn spec_w8_hc_read_coverage_warnings_and_no_false_truncation() {
    let sb = PeekSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_hc();
    sb.seed_hc_two_peers();

    let lead_hc = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")];
    let canary = "SPEC_W8_SCREEN_CANARY_77441";

    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "hc-w8",
            "--cwd",
            "/tmp",
            "--no-prompt",
            "--json",
        ],
        &lead_hc,
    );
    assert_eq!(sp.status.code(), Some(0));
    let addr = parse_stdout_json(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. CLI boundary `--lines 59` -> adapter `read_lines = 60` (fast path omitting `--lines`).
    //    Short visible screen (12 lines < 59): emits visible-only coverage warning in CLI & MCP,
    //    and MUST NOT falsely mark `truncated = true`!
    let short_visible = (1..=11)
        .map(|i| format!("visible line {i} {canary}\n"))
        .collect::<String>()
        + "› \n";
    fs::write(
        sb.mock_state.join(format!("hc_screen_{addr}")),
        &short_visible,
    )
    .unwrap();
    fs::write(sb.mock_state.join("hc.log"), "").unwrap();

    let pk59_short = parse_stdout_json(
        &sb.run_no_stdin(&["peek", "hc-w8", "--lines", "59", "--json"], &lead_hc),
    );
    assert_eq!(pk59_short["data"]["requested_lines"], 59);
    assert_eq!(pk59_short["data"]["returned_lines"], 12);
    assert_eq!(
        pk59_short["data"]["truncated"], false,
        "unrequested scrollback on hc fast path MUST NOT falsely set truncated=true: {pk59_short}"
    );
    assert!(
        pk59_short["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("visible screen only")),
        "short hc fast-path read MUST emit visible-only coverage warning: {pk59_short}"
    );
    let log59 = fs::read_to_string(sb.mock_state.join("hc.log")).unwrap();
    assert!(
        log59.lines().any(|l| l == format!("read {addr}")),
        "CLI `--lines 59` (`read_lines=60`) must use fast path `hc read {addr}`: {log59}"
    );
    assert!(
        !log59
            .lines()
            .any(|l| l.starts_with(&format!("read {addr} --lines"))),
        "CLI `--lines 59` must not pass `--lines`: {log59}"
    );

    // MCP `peek` emits the exact same visible-only warning!
    let mcp59 = sb.mcp_call(&lead_hc, "peek", json!({"child": "hc-w8", "lines": 59}));
    assert_eq!(mcp59["result"]["isError"], false);
    assert_eq!(
        mcp59["result"]["structuredContent"]["data"]["truncated"],
        false
    );
    assert!(
        mcp59["result"]["structuredContent"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("visible screen only")),
        "MCP peek must match CLI visible-only warning: {mcp59}"
    );

    // 2. Tall visible screen (65 lines >= 59): fast path satisfies requested lines, so NO
    //    visible-only shortage warning, and local capping accurately sets `truncated = true`.
    let tall_visible = (1..=64)
        .map(|i| format!("tall line {i} {canary}\n"))
        .collect::<String>()
        + "› \n";
    fs::write(
        sb.mock_state.join(format!("hc_screen_{addr}")),
        &tall_visible,
    )
    .unwrap();
    let pk59_tall = parse_stdout_json(
        &sb.run_no_stdin(&["peek", "hc-w8", "--lines", "59", "--json"], &lead_hc),
    );
    assert_eq!(pk59_tall["data"]["returned_lines"], 59);
    assert_eq!(pk59_tall["data"]["truncated"], true);
    assert!(
        !pk59_tall["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("visible screen only")),
        "sufficient visible screen should not emit shortage warning: {pk59_tall}"
    );

    // 3. CLI boundary `--lines 60` -> adapter `read_lines = 61` (passes `--lines 61` for scrollback!).
    let scrollback_body = (1..=70)
        .map(|i| format!("scrollback line {i} {canary}\n"))
        .collect::<String>()
        + "› \n";
    fs::write(
        sb.mock_state.join(format!("hc_screen_{addr}")),
        &short_visible,
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("hc_scrollback_{addr}")),
        &scrollback_body,
    )
    .unwrap();
    fs::write(sb.mock_state.join("hc.log"), "").unwrap();

    let pk60_ok = parse_stdout_json(
        &sb.run_no_stdin(&["peek", "hc-w8", "--lines", "60", "--json"], &lead_hc),
    );
    assert_eq!(pk60_ok["data"]["returned_lines"], 60);
    assert_eq!(pk60_ok["data"]["truncated"], true);
    assert!(
        pk60_ok["warnings"].as_array().unwrap().is_empty(),
        "successful scrollback read should emit zero degradation warnings: {pk60_ok}"
    );
    let log60 = fs::read_to_string(sb.mock_state.join("hc.log")).unwrap();
    assert!(
        log60
            .lines()
            .any(|l| l == format!("read {addr} --lines 61")),
        "CLI `--lines 60` (`read_lines=61`) must request scrollback `--lines 61`: {log60}"
    );

    // 4. Scrollback `timeout` fallback -> emits timeout degradation warning in CLI & MCP, `truncated=false`!
    fs::write(
        sb.mock_state.join(format!("hc_read_mode_{addr}")),
        "timeout",
    )
    .unwrap();
    let pk60_timeout = parse_stdout_json(
        &sb.run_no_stdin(&["peek", "hc-w8", "--lines", "60", "--json"], &lead_hc),
    );
    assert_eq!(pk60_timeout["data"]["returned_lines"], 12);
    assert_eq!(pk60_timeout["data"]["truncated"], false);
    assert!(
        pk60_timeout["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w
                .as_str()
                .unwrap_or("")
                .contains("scrollback read timed out")),
        "timeout fallback MUST warn caller: {pk60_timeout}"
    );
    let mcp60_timeout = sb.mcp_call(&lead_hc, "peek", json!({"child": "hc-w8", "lines": 60}));
    assert!(
        mcp60_timeout["result"]["structuredContent"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w
                .as_str()
                .unwrap_or("")
                .contains("scrollback read timed out")),
        "MCP timeout fallback MUST match CLI warning: {mcp60_timeout}"
    );

    // 5. Scrollback `read_failed` fallback -> emits read-failed degradation warning, `truncated=false`!
    fs::write(
        sb.mock_state.join(format!("hc_read_mode_{addr}")),
        "read_failed",
    )
    .unwrap();
    let pk60_rf = parse_stdout_json(
        &sb.run_no_stdin(&["peek", "hc-w8", "--lines", "60", "--json"], &lead_hc),
    );
    assert_eq!(pk60_rf["data"]["truncated"], false);
    assert!(
        pk60_rf["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("scrollback read failed")),
        "read_failed fallback MUST warn caller: {pk60_rf}"
    );

    // 6. `[hc] incomplete:` marker -> emits explicit incomplete-output warning!
    let _ = fs::remove_file(sb.mock_state.join(format!("hc_read_mode_{addr}")));
    fs::write(
        sb.mock_state.join(format!("hc_screen_{addr}")),
        format!("output {canary}\n› \n[hc] incomplete: older output may be missing\n"),
    )
    .unwrap();
    let pk_inc = parse_stdout_json(
        &sb.run_no_stdin(&["peek", "hc-w8", "--lines", "10", "--json"], &lead_hc),
    );
    assert!(
        pk_inc["warnings"].as_array().unwrap().iter().any(|w| w
            .as_str()
            .unwrap_or("")
            .contains("reported incomplete output")),
        "`[hc] incomplete:` MUST surface explicit warning: {pk_inc}"
    );

    // 7. Zero screen persistence check across SQLite, WAL, logs, backups!
    sb.stop_daemon();
    let hits = scan_dir_for_canary(&sb.state_dir, canary);
    assert!(
        hits.is_empty(),
        "SPEC-W8 screen canary leaked to disk: {hits:?}"
    );
}

#[test]
fn m4_parent_peek_advertises_bounded_text_only_for_owned_turn() {
    let sb = PeekSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.seed_herdr_two_peers();
    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--name",
            "文本子",
            "--full-name",
            "m4-peek-child",
            "--role",
            "text peek test",
            "--prompt",
            "Run M4 peek checks",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        sp.status.code(),
        Some(0),
        "spawn failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_data = parse_stdout_json(&sp)["data"].clone();
    let child_pane = sp_data["pane_id"].as_str().unwrap().to_string();
    let ask_id = sp_data["initial_ask_id"].as_str().unwrap().to_string();

    let set_status = |status: &str| {
        let mut doc: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
                .unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == child_pane {
                a["agent_status"] = json!(status);
                a["state_change_seq"] = json!(a["state_change_seq"].as_i64().unwrap_or(0) + 1);
            }
        }
        fs::write(
            sb.mock_state.join("agents.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
    };

    let text_modal = "Provide feedback for the next step:\n> \nEnter to submit · Esc to cancel\n";
    let approval_modal = "Do you want to run `cargo test`?\n› 1. Allow once\n  2. Deny\n";

    // 1. Parent-owned open turn with recognized non-security text modal -> advertises bounded
    //    `text_input` + one-time `prompt_id` in BOTH CLI and MCP `peek`.
    set_status("blocked");
    fs::write(
        sb.mock_state.join(format!("screen_{child_pane}")),
        text_modal,
    )
    .unwrap();
    let pk_cli = parse_stdout_json(&sb.run_no_stdin(&["peek", "m4-peek-child", "--json"], &lead));
    let blk_cli = &pk_cli["data"]["blocking"];
    assert_eq!(blk_cli["requires_human"], false);
    assert_eq!(blk_cli["parent_answerable"], true);
    assert!(blk_cli["prompt_id"].as_str().is_some());
    assert_eq!(blk_cli["allowed_actions"], json!(["cancel"]));
    assert_eq!(blk_cli["text_input"]["max_bytes"], 200);
    assert_eq!(blk_cli["text_input"]["policy_id"], "single_line_no_control");

    let pk_mcp = sb.mcp_call(&lead, "peek", json!({"child": "m4-peek-child"}));
    assert_ne!(pk_mcp["result"]["isError"], true);
    let blk_mcp = &pk_mcp["result"]["structuredContent"]["data"]["blocking"];
    assert_eq!(blk_mcp["parent_answerable"], true);
    assert!(blk_mcp["prompt_id"].as_str().is_some());
    assert_eq!(blk_mcp["text_input"]["max_bytes"], 200);
    assert_eq!(blk_mcp["text_input"]["policy_id"], "single_line_no_control");

    // 2. Choice-only approval prompt -> advertises `prompt_id` with NO `text_input`.
    fs::write(
        sb.mock_state.join(format!("screen_{child_pane}")),
        approval_modal,
    )
    .unwrap();
    let pk_choice =
        parse_stdout_json(&sb.run_no_stdin(&["peek", "m4-peek-child", "--json"], &lead));
    let blk_choice = &pk_choice["data"]["blocking"];
    assert_eq!(blk_choice["parent_answerable"], true);
    assert!(blk_choice["prompt_id"].as_str().is_some());
    assert!(
        blk_choice.get("text_input").is_none() || blk_choice["text_input"].is_null(),
        "choice-only prompt MUST NOT advertise text_input: {blk_choice}"
    );

    // 3. Sensitive text prompts (sudo / API KEY / wrapped api\nkey / private key / password / OTP)
    //    MUST stay human-only with ZERO `prompt_id` and ZERO `text_input`.
    for sensitive in [
        "Provide feedback for sudo escalation:\n> \nEnter to submit · Esc to cancel\n",
        "Provide feedback with API KEY:\n> \nEnter to submit · Esc to cancel\n",
        "Provide feedback with api\nkey:\n> \nEnter to submit · Esc to cancel\n",
        "Provide feedback with private key:\n> \nEnter to submit · Esc to cancel\n",
        "Provide feedback password:\n> \nEnter to submit · Esc to cancel\n",
        "Provide feedback OTP:\n> \nEnter to submit · Esc to cancel\n",
    ] {
        fs::write(
            sb.mock_state.join(format!("screen_{child_pane}")),
            sensitive,
        )
        .unwrap();
        let pk_sec =
            parse_stdout_json(&sb.run_no_stdin(&["peek", "m4-peek-child", "--json"], &lead));
        let blk_sec = &pk_sec["data"]["blocking"];
        assert_eq!(
            blk_sec["requires_human"], true,
            "sensitive prompt must require human: {sensitive:?} -> {blk_sec}"
        );
        assert_eq!(blk_sec["parent_answerable"], false);
        assert!(blk_sec["prompt_id"].is_null());
        assert!(blk_sec.get("text_input").is_none() || blk_sec["text_input"].is_null());
    }

    // 4. Closed turn -> even if a non-security text modal sits on screen, parent `peek` MUST NOT
    //    issue `prompt_id` or advertise `text_input` (`parent_answerable = false`).
    set_status("idle");
    let child_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", child_pane.as_str())];
    let rep = sb.run_with_stdin(
        &["reply", &ask_id, "--json"],
        &child_env,
        "Turn 1 complete.",
    );
    assert_eq!(rep.status.code(), Some(0));

    set_status("blocked");
    fs::write(
        sb.mock_state.join(format!("screen_{child_pane}")),
        text_modal,
    )
    .unwrap();
    let pk_closed =
        parse_stdout_json(&sb.run_no_stdin(&["peek", "m4-peek-child", "--json"], &lead));
    let blk_closed = &pk_closed["data"]["blocking"];
    assert_eq!(blk_closed["parent_answerable"], false);
    assert!(blk_closed["prompt_id"].is_null());
    assert!(
        blk_closed.get("text_input").is_none() || blk_closed["text_input"].is_null(),
        "closed turn MUST NOT advertise text_input: {blk_closed}"
    );

    sb.stop_daemon();
}

fn rusqlite_params_i64_str(n: i64, s: &str) -> (i64, &str) {
    (n, s)
}
