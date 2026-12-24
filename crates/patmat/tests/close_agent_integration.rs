//! End-to-end integration tests for Phase 3 Issue #38
//! (`[35] 全局关闭、影响确认与子会话清理`; ADR 0003, ADR 0005, ADR 0006, ADR 0007, ADR 0008).
//!
//! Covers every Issue #38 acceptance criterion without paid live LLM calls, using the compiled
//! `patmat-rs` daemon + CLI + MCP binaries, isolated temp directories, mock `herdr` & `hc`
//! hosts with exact invocation counters, concurrency barriers, and byte-level zero-draft-leak scans:
//! - AC1: Dual-entry `close_agent` (Full Desktop MCP + `patmat manage close` CLI) across `herdr`
//!   and `hc`; Full catalog exposes all 13/13 tools while `LegacyBasic` stays strictly at 3 tools;
//!   direct close ONLY when verified idle (zero running turns, zero pending/unknown queue items,
//!   zero unsent draft, zero working/impacted sub-agents); impact scope refusal with zero draft
//!   content leakage (single-line + multiline CJK canaries scanned across responses, CLI, SQLite,
//!   WAL, SHM, backups, `daemon.log`, and `PATMAT_MCP_LOG`); bare `--force` rejected without
//!   snapshot; snapshot-bound force close re-verifies live state right before close (`impact_changed`
//!   + fresh snapshot on drift) and enforces one-time use + expiry.
//! - AC2: Stale close (by `instance:<old>` or name + old snapshot after same-name replacement)
//!   fails closed with zero close on replacement; parent `dismiss` (even `--force`) forbidden while
//!   sub-agent runs a management turn, has pending management queue items, or has unresolved
//!   management `delivery_unknown`; ordinary peers cannot close others; ambiguous-origin desktop
//!   client enforces local confirmation BEFORE discovery/screen/host close; `--yes` / `-y` strictly
//!   forbidden; legacy daemon without `management.close_agent.v1` fails closed.
//! - AC3: Closing a Main Agent and detecting confirmed true parent exit (both reconciliation AND
//!   background monitor with zero RPC calls and all management clients disconnected, across `herdr`
//!   and `hc`) cascade ONLY to actual owned sub-agents (`spawn_relations`), terminate in-flight
//!   turns & pending queue items, preserve `delivery_unknown` evidence, wake blocked waiters,
//!   deliver per-item outcome notifications to actual live originators (never leaking management
//!   task bodies to parents), keep independently delegated colleagues running untouched, never
//!   auto-kill unverified orphan `spawn_reservations`, and report partial close failures truthfully
//!   (`partial_failure`, `all_succeeded == false`, failed child kept un-ended in SQLite).
//! - AC4: Management client disconnect, temporary host unreachable (`herdr` & `hc`), and `hc`
//!   transient foreground command NEVER trigger cascade cleanup; same-name parent/child rebuild
//!   never harms rebuilt instances or resurrects old tasks; concurrency barriers for `close_agent`
//!   racing `send_message` and `close_agent` racing `cancel_task` serialize cleanly with single
//!   winners and zero task resurrection.

#![cfg(feature = "test-support")]

#[path = "common/desktop.rs"]
mod desktop_common;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use patmat::desktop::{SigningPolicy, VerifiedChain};
use patmat_core::config::ConcurrencyConfig;
use patmat_proto::{
    DAEMON_CAPABILITIES, HelloResult, MAX_FRAME_BYTES, PROTO_VERSION, RpcError, RpcResponse,
    capability, parse_request, read_frame, rpc_code, write_frame,
};
use patmat_store::{NewSpawnReservationParams, SpawnAdmission, SpawnReservationState, Store};
use serde_json::{Value, json};
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Shared Dual-Host Sandbox for Close / Cleanup / Concurrency Testing
// ---------------------------------------------------------------------------

struct CloseSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    config_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
    apps_dir: PathBuf,
    herdr_sock: String,
    mcp_log: PathBuf,
}

impl CloseSandbox {
    fn new(prefix: &str) -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix(prefix)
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
        let config_dir = root.path().join("config");
        let mock_state = root.path().join("mock-state");
        let state_dir = root.path().join("daemon-state");
        let apps_dir = root.path().join("Applications");
        let mcp_log = root.path().join("mcp-redacted.log");
        for d in [
            &bin_dir,
            &home_dir,
            &config_dir,
            &mock_state,
            &state_dir,
            &apps_dir,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700)).unwrap();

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
        let sb = Self {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            config_dir,
            mock_state,
            state_dir,
            socket_path,
            apps_dir,
            herdr_sock,
            mcp_log,
        };
        sb.install_dummy_cli("claude");
        sb.install_dummy_cli("codex");
        sb.install_mock_herdr();
        sb.install_mock_hc();
        sb.seed_herdr_agents();
        sb.seed_hc_terminals();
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

    fn install_dummy_cli(&self, name: &str) {
        write_exec(
            &self.bin_dir.join(name),
            &format!(
                "#!/usr/bin/env bash\nif [ \"${{1:-}}\" = \"--version\" ]; then printf '{name} 1.0.0\\n'; fi\nexit 0\n"
            ),
        );
    }

    fn seed_herdr_agents(&self) {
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
                            "cwd": "/tmp/proj-lead",
                            "tab_id": "tab-1",
                            "terminal_id": "term_lead_1",
                            "state_change_seq": 1,
                            "agent_session": {
                                "agent": "claude",
                                "source": "herdr:claude",
                                "kind": "id",
                                "value": "sess-lead-1"
                            },
                            "tokens": {"name": "lead", "short": "Lead", "role": "coordinator"}
                        },
                        {
                            "pane_id": "w1:p2",
                            "name": "peer",
                            "agent": "claude",
                            "agent_status": "idle",
                            "cwd": "/tmp/proj-peer",
                            "tab_id": "tab-2",
                            "terminal_id": "term_peer_1",
                            "state_change_seq": 1,
                            "agent_session": {
                                "agent": "claude",
                                "source": "herdr:claude",
                                "kind": "id",
                                "value": "sess-peer-1"
                            },
                            "tokens": {"name": "peer", "short": "Peer", "role": "backend"}
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();
    }

    fn seed_hc_terminals(&self) {
        fs::write(
            self.mock_state.join("terminals.json"),
            json!({
                "result": {
                    "terminals": [
                        {
                            "address": "t1",
                            "name": "hc-main",
                            "state": "live",
                            "reported": true,
                            "turn": 1,
                            "pid": 4001,
                            "created_ms": 1_700_000_001_000i64,
                            "cwd": "/tmp/proj-hc",
                            "foreground": {"name": "claude", "pid": 4001, "cwd": "/tmp/proj-hc"},
                            "program": {"name": "claude", "pid": 4001},
                            "status": {"app": "claude", "state": "idle"},
                            "labels": {"patmat.name": "hc-main", "patmat.short": "HcMain", "patmat.role": "infra"}
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}

if [ "${1:-}" = "--socket" ]; then
  shift 2
fi

printf '%s\n' "$*" >>"$state/herdr.log"

if [ "${1:-}" = "--version" ]; then
  printf 'herdr 0.9.5-mock\n'
  exit 0
fi

if [ -f "$state/herdr_unreachable" ]; then
  printf '{"error":{"code":"unavailable","message":"herdr temporarily unreachable"}}\n' >&2
  exit 1
fi

case "${1:-}" in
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
      prompt)
        target=$1; text=$2
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        pane=$(jq -r --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0].pane_id // $t' "$state/agents.json")
        if [ -f "$state/prompt_stalled_once_${pane}" ]; then
          rm -f "$state/prompt_stalled_once_${pane}"
          tmp=$(mktemp)
          jq --arg p "$pane" \
            '.result.agents |= map(if .pane_id == $p then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' \
            "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
          rmdir "$alock"
          printf '{"error":{"code":"agent_prompt_stalled","message":"stalled"}}\n' >&2
          exit 1
        fi
        jq -cn --arg pane "$pane" --arg text "$text" '{pane: $pane, text: $text}' >>"$state/herdr_deliveries.jsonl"
        tmp=$(mktemp)
        jq --arg p "$pane" \
          '.result.agents |= map(if .pane_id == $p then .state_change_seq = ((.state_change_seq // 0) + 1) | .agent_status = "working" else . end)' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
        printf '{"result":{"ok":true,"agent_status":"working"}}\n'
        ;;
      read)
        target=$1; shift
        printf '%s\n' "$target" >>"$state/herdr_reads.log"
        read_lines=""
        while [ $# -gt 0 ]; do
          case "$1" in
            --lines) read_lines=$2; shift 2 ;;
            *) shift ;;
          esac
        done
        if [ -f "$state/read_fail_${target}" ]; then
          printf '{"error":{"code":"read_failed","message":"screen read failed"}}\n' >&2
          exit 1
        fi
        src=""
        if [ -f "$state/screen_${target}" ]; then
          src="$state/screen_${target}"
        elif [ -f "$state/screen" ]; then
          src="$state/screen"
        fi
        if [ -n "$src" ]; then
          if [ -n "$read_lines" ]; then
            tail -n "$read_lines" "$src"
          else
            cat "$src"
          fi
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
        seq=$(cat "$state/spawn_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/spawn_seq"
        tab_id=$(cat "$state/tab_for_${pane}" 2>/dev/null || echo "tab-sub-${seq}")
        sess_val="sess-${pane}-${name}-${seq}"
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg sv "$sess_val" \
          '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp/proj-sub", tab_id:$tab, terminal_id:("term_" + $p + "_" + $sv), state_change_seq:1, agent_session:{agent:$k, source:("herdr:" + $k), kind:"id", value:$sv}, tokens:{name:$n, short:$n}}]' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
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
      process-info)
        pane=""
        while [ $# -gt 0 ]; do
          case "$1" in
            --pane) pane=$2; shift 2 ;;
            *) pane=$1; shift ;;
          esac
        done
        printf '{"result":{"process_info":{"pane_id":"%s","shell_pid":99993}}}\n' "$pane"
        ;;
      report-metadata)
        pane=$1; shift
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        cp "$state/agents.json" "$tmp"
        while [ $# -gt 0 ]; do
          case "$1" in
            --token)
              kv=$2; k=${kv%%=*}; v=${kv#*=}
              tmp2=$(mktemp)
              jq --arg p "$pane" --arg k "$k" --arg v "$v" \
                '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp2"
              mv "$tmp2" "$tmp"
              shift 2 ;;
            --clear-token)
              k=$2
              tmp2=$(mktemp)
              jq --arg p "$pane" --arg k "$k" \
                '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) | del(.[$k])) else . end)' "$tmp" >"$tmp2"
              mv "$tmp2" "$tmp"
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
        printf 'pane:%s\n' "$pane" >>"$state/herdr_closes.log"
        if [ -f "$state/fail_close_${pane}" ]; then
          printf '{"error":{"code":"io_error","message":"injected pane close failure"}}\n' >&2
          exit 1
        fi
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(select(.pane_id != $p))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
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
        pane_id="w1:p$((50 + seq))"
        printf '%s\n' "$tab_id" >"$state/tab_for_${pane_id}"
        printf '%s\n' "$pane_id" >"$state/pane_for_${tab_id}"
        printf '{"result":{"tab":{"tab_id":"%s"},"root_pane":{"pane_id":"%s"}}}\n' "$tab_id" "$pane_id"
        ;;
      get)
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1}}}\n' "$1"
        ;;
      close)
        tab=$1
        pane=$(cat "$state/pane_for_${tab}" 2>/dev/null || echo "")
        printf 'tab:%s\n' "$tab" >>"$state/herdr_closes.log"
        if [ -f "$state/fail_close_${tab}" ] || { [ -n "$pane" ] && [ -f "$state/fail_close_${pane}" ]; }; then
          printf '{"error":{"code":"io_error","message":"injected tab close failure"}}\n' >&2
          exit 1
        fi
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg t "$tab" '.result.agents |= map(select(.tab_id != $t))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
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

if [ "${1:-}" = "--version" ]; then
  printf 'hc 0.1.23-mock\n'
  exit 0
fi

if [ -f "$state/hc_unreachable" ]; then
  printf '{"error":{"kind":"unavailable","message":"hc host temporarily unreachable"}}\n' >&2
  exit 1
fi

case "${1:-}" in
  connect)
    req=$(cat)
    method=$(jq -r '.method // ""' <<<"$req")
    case "$method" in
      terminal.list)
        cat "$state/terminals.json"
        ;;
      terminal.get)
        addr=$(jq -r '.params.address // ""' <<<"$req")
        out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0] // empty | {result:{terminal:.}}' "$state/terminals.json")
        if [ -z "$out" ]; then
          printf '{"error":{"kind":"not_found","message":"no terminal %s"}}\n' "$addr" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      *)
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  list)
    cat "$state/terminals.json"
    ;;
  get)
    addr=$2
    out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a or .name == $a or (.labels["patmat.name"] // "") == $a)][0] // empty' "$state/terminals.json")
    if [ -z "$out" ]; then
      printf '{"error":{"kind":"not_found","message":"no terminal %s"}}\n' "$addr" >&2
      exit 1
    fi
    printf '%s\n' "$out"
    ;;
  read)
    addr=$2; shift 2
    printf '%s\n' "$addr" >>"$state/hc_reads.log"
    read_lines=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --lines) read_lines=$2; shift 2 ;;
        *) shift ;;
      esac
    done
    if [ -f "$state/hc_read_fail_${addr}" ]; then
      printf '{"error":{"kind":"read_failed","message":"hc read failed"}}\n' >&2
      exit 1
    fi
    if [ -f "$state/hc_screen_${addr}" ]; then
      if [ -n "$read_lines" ]; then
        tail -n "$read_lines" "$state/hc_screen_${addr}"
      else
        cat "$state/hc_screen_${addr}"
      fi
    else
      printf '› Ask anything...\n'
    fi
    ;;
  send)
    addr=$2; text=$3
    jq -cn --arg a "$addr" --arg t "$text" '{addr:$a, text:$t}' >>"$state/hc_deliveries.jsonl"
    alock="$state/terminals.lock"
    while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
    tmp=$(mktemp)
    jq --arg a "$addr" \
      '.result.terminals |= map(if .address == $a then .status.state = "working" | .turn = ((.turn // 0) + 1) else . end)' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    rmdir "$alock"
    printf '{"started":true}\n'
    ;;
  label)
    addr=$2; shift 2
    alock="$state/terminals.lock"
    while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
    tmp=$(mktemp)
    cp "$state/terminals.json" "$tmp"
    while [ $# -gt 0 ]; do
      case "$1" in
        --json) shift ;;
        *=*)
          k=${1%%=*}; v=${1#*=}
          tmp2=$(mktemp)
          jq --arg a "$addr" --arg k "$k" --arg v "$v" \
            '.result.terminals |= map(if .address == $a then .labels = ((.labels // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp2"
          mv "$tmp2" "$tmp"
          shift ;;
        *) shift ;;
      esac
    done
    mv "$tmp" "$state/terminals.json"
    rmdir "$alock"
    printf '{"ok":true}\n'
    ;;
  run)
    shift
    name="" cwd="/tmp" labels_json="{}"
    while [ $# -gt 0 ]; do
      case "$1" in
        --name) name=$2; shift 2 ;;
        --cwd) cwd=$2; shift 2 ;;
        --label)
          kv=$2; k=${kv%%=*}; v=${kv#*=}
          labels_json=$(jq -cn --argjson obj "$labels_json" --arg k "$k" --arg v "$v" '$obj + {($k): $v}')
          shift 2 ;;
        --) shift; break ;;
        *) shift ;;
      esac
    done
    prog=$(basename "${1:-claude}")
    seq=$(cat "$state/hc_seq" 2>/dev/null || echo 10)
    seq=$((seq + 1))
    printf '%s\n' "$seq" >"$state/hc_seq"
    addr="t${seq}"
    pid=$((5000 + seq))
    created_ms=$((1700000000000 + seq * 1000))
    parent_id="${HC_TERMINAL_ID:-}"
    alock="$state/terminals.lock"
    while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg p "$prog" --arg c "$cwd" --arg par "$parent_id" \
      --argjson pid "$pid" --argjson cm "$created_ms" --argjson lbl "$labels_json" \
      '.result.terminals += [{address:$a, name:$n, state:"live", reported:true, parent:(if $par == "" then null else $par end), turn:1, pid:$pid, created_ms:$cm, cwd:$c, program:{name:$p, pid:$pid}, foreground:{name:$p, pid:$pid, cwd:$c}, status:{app:$p, state:"idle"}, labels:$lbl}]' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    rmdir "$alock"
    printf '{"address":"%s"}\n' "$addr"
    ;;
  kill)
    addr=$2
    printf '%s\n' "$addr" >>"$state/hc_kills.log"
    if [ -f "$state/hc_fail_kill_${addr}" ]; then
      printf '{"error":{"kind":"io_error","message":"injected hc kill failure"}}\n' >&2
      exit 1
    fi
    if [ ! -f "$state/hc_kill_stay_live_${addr}" ]; then
      alock="$state/terminals.lock"
      while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
      tmp=$(mktemp)
      jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .state = "exited" else . end)' "$state/terminals.json" >"$tmp"
      mv "$tmp" "$state/terminals.json"
      rmdir "$alock"
    fi
    printf '{"ok":true}\n'
    ;;
  rm)
    addr=$2
    alock="$state/terminals.lock"
    while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(select(.address != $a))' "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    rmdir "$alock"
    printf '{"ok":true}\n'
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("hc"), script);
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
        c.env("PATMAT_MCP_LOG", &self.mcp_log);
        c
    }

    fn run_herdr_as(&self, pane: &str, args: &[&str], stdin_opt: Option<&str>) -> Output {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "1");
        c.env("HERDR_PANE_ID", pane);
        c.env("HERDR_SOCKET_PATH", &self.herdr_sock);
        run_cmd_with_stdin(c, stdin_opt)
    }

    fn run_hc_as(&self, terminal_id: &str, args: &[&str], stdin_opt: Option<&str>) -> Output {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "0");
        c.env("HC_TERMINAL_ID", terminal_id);
        run_cmd_with_stdin(c, stdin_opt)
    }

    fn run_manage(&self, args: &[&str], stdin_opt: Option<&str>) -> Output {
        run_cmd_with_stdin(self.cmd(args), stdin_opt)
    }

    /// Run `manage session start --json` followed by `manage session stop --json` inside an
    /// explicit controlling PTY shell so continuous CLI management session binding works
    /// deterministically even on headless CI runners without an inherited controlling TTY.
    fn run_manage_session_start_and_stop_in_pty(&self) {
        use std::os::unix::process::CommandExt;

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let rc = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed: {}", std::io::Error::last_os_error());

        struct FdGuard(libc::c_int);
        impl Drop for FdGuard {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    unsafe {
                        libc::close(self.0);
                    }
                }
            }
        }
        let master_guard = FdGuard(master);
        let _slave_guard = FdGuard(slave);

        unsafe {
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(slave, &raw mut term) == 0 {
                term.c_lflag &= !libc::ECHO;
                let _ = libc::tcsetattr(slave, libc::TCSANOW, &raw const term);
            }
            let _ = libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
            let _ = libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
        }

        let tty_name = unsafe {
            let ptr = libc::ttyname(slave);
            assert!(!ptr.is_null(), "ttyname(slave) returned null");
            std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
        };
        let c_tty = std::ffi::CString::new(tty_name).unwrap();

        let seq_dir = tempfile::Builder::new()
            .prefix("pm38pty-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else {
                std::path::PathBuf::from("/tmp")
            })
            .unwrap();
        let script_path = seq_dir.path().join("run.sh");
        let start_out = seq_dir.path().join("start.out");
        let start_err = seq_dir.path().join("start.err");
        let start_rc = seq_dir.path().join("start.rc");
        let stop_out = seq_dir.path().join("stop.out");
        let stop_err = seq_dir.path().join("stop.err");
        let stop_rc = seq_dir.path().join("stop.rc");
        let done_flag = seq_dir.path().join("done.flag");
        let body = format!(
            "\"$PATMAT_BIN\" manage session start --json >'{}' 2>'{}'\n\
             printf '%d' \"$?\" >'{}'\n\
             \"$PATMAT_BIN\" manage session stop --json >'{}' 2>'{}'\n\
             printf '%d' \"$?\" >'{}'\n\
             : >'{}'\n",
            start_out.display(),
            start_err.display(),
            start_rc.display(),
            stop_out.display(),
            stop_err.display(),
            stop_rc.display(),
            done_flag.display(),
        );
        fs::write(&script_path, body).unwrap();

        let mut cmd = Command::new("/bin/sh");
        cmd.env_clear();
        cmd.env("PATH", self.path_env());
        cmd.env("HOME", &self.home_dir);
        cmd.env("MOCK_STATE", &self.mock_state);
        cmd.env("PATMAT_TEST_MODE", "1");
        cmd.env("PATMAT_STATE_DIR", &self.state_dir);
        cmd.env("PATMAT_CONFIG_DIR", &self.config_dir);
        cmd.env("PATMAT_SOCKET", &self.socket_path);
        cmd.env("PATMAT_MCP_LOG", &self.mcp_log);
        cmd.env("PATMAT_BIN", self.patmat_bin());
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let fd = libc::open(c_tty.as_ptr(), libc::O_RDWR);
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(fd, libc::TIOCSCTTY as libc::c_ulong, 1 as libc::c_int) < 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(fd);
                    return Err(err);
                }
                if libc::dup2(fd, 0) < 0 || libc::dup2(fd, 1) < 0 || libc::dup2(fd, 2) < 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(fd);
                    return Err(err);
                }
                if fd > 2 {
                    libc::close(fd);
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn /bin/sh on PTY");

        let line = format!(". '{}'\n", script_path.display());
        let bytes = line.as_bytes();
        let mut written = 0;
        while written < bytes.len() {
            let n = unsafe {
                libc::write(
                    master_guard.0,
                    bytes[written..].as_ptr().cast::<libc::c_void>(),
                    bytes.len() - written,
                )
            };
            assert!(n > 0, "write to PTY master failed");
            written += n as usize;
        }

        let deadline = Instant::now() + Duration::from_secs(15);
        while !done_flag.exists() {
            let mut pfd = libc::pollfd {
                fd: master_guard.0,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&raw mut pfd, 1, 20) };
            if ready > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let mut trash = [0u8; 1024];
                let _ = unsafe {
                    libc::read(
                        master_guard.0,
                        trash.as_mut_ptr().cast::<libc::c_void>(),
                        trash.len(),
                    )
                };
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("timed out waiting for PTY manage session start/stop");
            }
        }
        let _ = unsafe {
            let exit_cmd = b"exit\n";
            libc::write(
                master_guard.0,
                exit_cmd.as_ptr().cast::<libc::c_void>(),
                exit_cmd.len(),
            )
        };
        let _ = child.kill();
        let _ = child.wait();

        let s_rc = fs::read_to_string(&start_rc)
            .unwrap_or_default()
            .trim()
            .parse::<i32>()
            .unwrap_or(-1);
        assert_eq!(
            s_rc,
            0,
            "PTY manage session start failed: stdout={} stderr={}",
            fs::read_to_string(&start_out).unwrap_or_default(),
            fs::read_to_string(&start_err).unwrap_or_default(),
        );
        let e_rc = fs::read_to_string(&stop_rc)
            .unwrap_or_default()
            .trim()
            .parse::<i32>()
            .unwrap_or(-1);
        assert_eq!(
            e_rc,
            0,
            "PTY manage session stop failed: stdout={} stderr={}",
            fs::read_to_string(&stop_out).unwrap_or_default(),
            fs::read_to_string(&stop_err).unwrap_or_default(),
        );
    }

    /// Mutate mock `agents.json` or `terminals.json` under the same `mkdir` lock (`agents.lock` /
    /// `terminals.lock`) and atomic temp-file rename protocol used by the mock `herdr`/`hc` scripts
    /// so concurrent background `pane report-metadata` / `prompt` / `send` calls can never clobber
    /// test-driven state transitions.
    fn mutate_mock_json(&self, file_name: &str, lock_name: &str, f: impl FnOnce(&mut Value)) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);

        let lock_dir = self.mock_state.join(lock_name);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match fs::create_dir(&lock_dir) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out acquiring mock lock {}",
                        lock_dir.display()
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("failed to acquire mock lock {}: {e}", lock_dir.display()),
            }
        }
        struct LockGuard(PathBuf);
        impl Drop for LockGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir(&self.0);
            }
        }
        let _guard = LockGuard(lock_dir);

        let path = self.mock_state.join(file_name);
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        f(&mut doc);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .mock_state
            .join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
        fs::write(&tmp, doc.to_string()).unwrap();
        fs::rename(&tmp, &path).unwrap();
    }

    fn mutate_herdr_agents(&self, f: impl FnOnce(&mut Value)) {
        self.mutate_mock_json("agents.json", "agents.lock", f);
    }

    fn mutate_hc_terminals(&self, f: impl FnOnce(&mut Value)) {
        self.mutate_mock_json("terminals.json", "terminals.lock", f);
    }

    fn set_herdr_status(&self, pane: &str, status: &str) {
        self.mutate_herdr_agents(|doc| {
            for a in doc["result"]["agents"].as_array_mut().unwrap() {
                if a["pane_id"] == pane {
                    a["agent_status"] = Value::String(status.to_string());
                    let next = a["state_change_seq"].as_i64().unwrap_or(0) + 1;
                    a["state_change_seq"] = json!(next);
                }
            }
        });
    }

    fn set_herdr_screen(&self, pane: &str, screen: &str) {
        fs::write(self.mock_state.join(format!("screen_{pane}")), screen).unwrap();
    }

    fn clear_herdr_screen(&self, pane: &str) {
        let _ = fs::remove_file(self.mock_state.join(format!("screen_{pane}")));
    }

    fn remove_herdr_agent(&self, pane: &str) {
        self.mutate_herdr_agents(|doc| {
            doc["result"]["agents"]
                .as_array_mut()
                .unwrap()
                .retain(|a| a["pane_id"] != pane);
        });
    }

    fn add_or_replace_herdr_agent(
        &self,
        pane: &str,
        name: &str,
        session_val: &str,
        terminal_id: &str,
        status: &str,
    ) {
        self.mutate_herdr_agents(|doc| {
            let arr = doc["result"]["agents"].as_array_mut().unwrap();
            arr.retain(|a| a["pane_id"] != pane);
            arr.push(json!({
                "pane_id": pane,
                "name": name,
                "agent": "claude",
                "agent_status": status,
                "cwd": format!("/tmp/proj-{name}"),
                "tab_id": format!("tab-{pane}"),
                "terminal_id": terminal_id,
                "state_change_seq": 1,
                "agent_session": {
                    "agent": "claude",
                    "source": "herdr:claude",
                    "kind": "id",
                    "value": session_val
                },
                "tokens": {"name": name, "short": name, "role": "worker"}
            }));
        });
    }

    fn set_hc_status(&self, addr: &str, status: &str) {
        self.mutate_hc_terminals(|doc| {
            for t in doc["result"]["terminals"].as_array_mut().unwrap() {
                if t["address"] == addr {
                    t["status"]["state"] = Value::String(status.to_string());
                    let next = t["turn"].as_i64().unwrap_or(0) + 1;
                    t["turn"] = json!(next);
                }
            }
        });
    }

    fn set_hc_screen(&self, addr: &str, screen: &str) {
        fs::write(self.mock_state.join(format!("hc_screen_{addr}")), screen).unwrap();
    }

    fn set_hc_foreground_shell(&self, addr: &str, fg_name: &str, include_status: bool) {
        self.mutate_hc_terminals(|doc| {
            for t in doc["result"]["terminals"].as_array_mut().unwrap() {
                if t["address"] == addr {
                    t["foreground"]["name"] = json!(fg_name);
                    if include_status {
                        t["status"] = json!({"app": "claude", "state": "idle"});
                    } else {
                        t["status"] = Value::Null;
                    }
                }
            }
        });
    }

    fn remove_hc_terminal(&self, addr: &str) {
        self.mutate_hc_terminals(|doc| {
            doc["result"]["terminals"]
                .as_array_mut()
                .unwrap()
                .retain(|t| t["address"] != addr);
        });
    }

    fn log_lines(&self, filename: &str) -> Vec<String> {
        let Ok(raw) = fs::read_to_string(self.mock_state.join(filename)) else {
            return Vec::new();
        };
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .map(str::to_string)
            .collect()
    }

    fn herdr_deliveries(&self) -> Vec<Value> {
        self.log_lines("herdr_deliveries.jsonl")
            .into_iter()
            .filter_map(|l| serde_json::from_str(&l).ok())
            .collect()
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

    fn setup_desktop_clients(&self) -> (PathBuf, PathBuf) {
        let claude_app = self.create_mock_app(
            "Claude",
            patmat::desktop::claude::EXPECTED_BUNDLE_ID,
            patmat::desktop::claude::EXPECTED_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
        );
        let deepseek_app = self.create_mock_app(
            "DeepSeek Harness",
            patmat::desktop::deepseek::EXPECTED_BUNDLE_ID,
            patmat::desktop::deepseek::EXPECTED_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
        );
        let claude_chain = claude_disclaimer_chain(&claude_app, &self.patmat_bin());
        let deepseek_chain = desktop_common::mock_direct_launch_chain(
            &deepseek_app,
            patmat::desktop::deepseek::EXPECTED_BUNDLE_ID,
            patmat::desktop::deepseek::EXPECTED_TEAM_ID,
            &self.patmat_bin(),
        );
        self.set_mock_chains(&[
            ("claude-desktop", claude_chain),
            ("deepseek-desktop", deepseek_chain),
        ]);

        let p1 = self.run_manage(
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
                deepseek_app.to_str().unwrap(),
                "--scope",
                "legacy_basic",
                "--json",
            ],
            None,
        );
        assert!(
            p2.status.success(),
            "pair deepseek-desktop failed: {}",
            String::from_utf8_lossy(&p2.stderr)
        );
        (claude_app, deepseek_app)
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

impl Drop for CloseSandbox {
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

fn write_exec(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn run_cmd_with_stdin(mut c: Command, stdin_opt: Option<&str>) -> Output {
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

fn parse_json_stdout(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "expected JSON stdout ({e}); exit={:?}\nstdout={text}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
    })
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

fn collect_all_files(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_all_files(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_zero_canary_in_state_and_logs(sb: &CloseSandbox, canaries: &[&str]) {
    let mut files = Vec::new();
    collect_all_files(&sb.state_dir, &mut files);
    if sb.mcp_log.exists() {
        files.push(sb.mcp_log.clone());
    }
    for f in files {
        let raw = fs::read(&f).unwrap_or_default();
        for canary in canaries {
            assert!(
                !bytes_contain(&raw, canary.as_bytes()),
                "FORBIDDEN draft canary {canary:?} leaked into persisted file {}",
                f.display()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// AC1: Direct close vs impact scope, zero draft leak, re-verify on drift,
//      expiry, dual-host (herdr + hc) & dual-entry (Full MCP + CLI)
// ---------------------------------------------------------------------------

#[test]
fn ac1_direct_close_impact_confirmation_zero_draft_leak_and_reverify_dual_host() {
    let sb = CloseSandbox::new("pm38-ac1-");

    // 0. Offline `--help` MUST exit 0 without starting daemon.
    let help = sb.run_manage(&["manage", "close", "--help"], None);
    assert!(help.status.success());
    assert!(
        !sb.socket_path.exists(),
        "manage close --help must not start daemon"
    );

    sb.setup_desktop_clients();

    // 1. Verify Full Desktop MCP exposes all 13/13 tools including `close_agent`, while
    //    `LegacyBasic` stays strictly at 3 tools and rejects `close_agent` with -32602.
    let mut ds_legacy = sb.spawn_manage_mcp("deepseek-desktop");
    let _ = ds_legacy.initialize();
    let legacy_tools: Vec<String> = ds_legacy.tools_list(2)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(legacy_tools, vec!["list_agents", "ask_agent", "get_result"]);
    assert_eq!(
        ds_legacy.call_tool(3, "close_agent", json!({"to": "peer"}))["error"]["code"],
        -32602
    );
    ds_legacy.close();

    let mut claude = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude.initialize();
    let full_tools: Vec<String> = claude.tools_list(2)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(full_tools.len(), 13);
    assert!(full_tools.contains(&"close_agent".to_string()));

    // 2. Direct close on confirmed-idle `hc` Main Agent (`hc-main` has plain-text placeholder
    //    `› Ask anything...\n` -> `is_clean_plain_placeholder() == true`) via Desktop MCP!
    //    First verify `working` status AND unsent CJK multiline draft on `hc-main` REFUSE direct
    //    close with ZERO leak!
    sb.set_hc_status("t1", "working");
    let hc_working_resp = claude.call_tool(9, "close_agent", json!({"to": "hc-main"}));
    assert_eq!(hc_working_resp["result"]["isError"], true);
    assert_eq!(
        hc_working_resp["result"]["structuredContent"]["data"]["status"],
        "confirmation_required"
    );
    assert_eq!(sb.log_lines("hc_kills.log").len(), 0);
    sb.set_hc_status("t1", "idle");

    const HC_DRAFT_CANARY: &str = "CLOSE_DRAFT_CANARY_HC_多行秘密草稿_38";
    sb.set_hc_screen(
        "t1",
        &format!("Previous output\n› 第一行草稿\n  {HC_DRAFT_CANARY}\n"),
    );
    let hc_draft_resp = claude.call_tool(10, "close_agent", json!({"to": "hc-main"}));
    assert_eq!(hc_draft_resp["result"]["isError"], true);
    let hc_draft_str = hc_draft_resp.to_string();
    assert!(
        !hc_draft_str.contains(HC_DRAFT_CANARY),
        "MCP close_agent response MUST NOT leak hc draft text"
    );
    let hc_data = &hc_draft_resp["result"]["structuredContent"]["data"];
    assert_eq!(hc_data["status"], "confirmation_required");
    assert_eq!(hc_data["impact"]["target_has_unsent_draft"], true);
    assert_eq!(hc_data["impact"]["target_multiline_draft"], true);
    assert!(
        hc_data["confirm_snapshot_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("cls_"))
    );
    assert_eq!(sb.log_lines("hc_kills.log").len(), 0);

    // Clear draft on `hc-main` back to clean plain-text placeholder -> direct close SUCCEEDS!
    sb.set_hc_screen("t1", "Previous output\n› Ask anything...\n");
    let hc_ok = claude.call_tool(11, "close_agent", json!({"to": "hc-main"}));
    assert_ne!(
        hc_ok["result"]["isError"], true,
        "hc direct close failed: {hc_ok}"
    );
    assert_eq!(
        hc_ok["result"]["structuredContent"]["data"]["status"],
        "closed"
    );
    assert_eq!(
        hc_ok["result"]["structuredContent"]["data"]["all_succeeded"],
        true
    );
    assert_eq!(sb.log_lines("hc_kills.log"), vec!["t1"]);

    // 3. On `herdr`: test unsent draft with secret canary (via CLI too!), unverified idle
    //    (`read_fail`), bare `force: true` without snapshot, running turn, pending queue,
    //    working sub-agent, impact drift re-verification, and snapshot expiry!
    const HERDR_DRAFT_CANARY: &str = "CLOSE_DRAFT_CANARY_HERDR_未发送草稿_38";
    sb.set_herdr_screen("w1:p2", &format!("hello\n› {HERDR_DRAFT_CANARY}\n"));
    let cli_draft = sb.run_manage(&["manage", "close", "peer", "--json"], None);
    assert!(!cli_draft.status.success());
    let cli_draft_stdout = String::from_utf8_lossy(&cli_draft.stdout);
    let cli_draft_stderr = String::from_utf8_lossy(&cli_draft.stderr);
    assert!(!cli_draft_stdout.contains(HERDR_DRAFT_CANARY));
    assert!(!cli_draft_stderr.contains(HERDR_DRAFT_CANARY));
    let cli_draft_doc = parse_json_stdout(&cli_draft);
    assert_eq!(cli_draft_doc["ok"], false);
    assert_eq!(cli_draft_doc["data"]["status"], "confirmation_required");
    assert_eq!(
        cli_draft_doc["data"]["impact"]["target_has_unsent_draft"],
        true
    );
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);

    // Unverified idle (`read_fail_w1:p2`) MUST refuse direct close even when host status == idle!
    fs::write(sb.mock_state.join("read_fail_w1:p2"), "1").unwrap();
    let unverified = claude.call_tool(12, "close_agent", json!({"to": "peer"}));
    assert_eq!(unverified["result"]["isError"], true);
    assert_eq!(
        unverified["result"]["structuredContent"]["data"]["status"],
        "confirmation_required"
    );
    assert_eq!(
        unverified["result"]["structuredContent"]["data"]["impact"]["target_idle_verified"],
        false
    );
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);

    // Bare `force: true` WITHOUT `confirm_snapshot_id` MUST STILL refuse with 0 closes!
    let bare_force = claude.call_tool(13, "close_agent", json!({"to": "peer", "force": true}));
    assert_eq!(bare_force["result"]["isError"], true);
    assert_eq!(
        bare_force["result"]["structuredContent"]["data"]["status"],
        "confirmation_required"
    );
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);
    fs::remove_file(sb.mock_state.join("read_fail_w1:p2")).unwrap();
    sb.set_herdr_screen("w1:p2", "› \n");

    // Direct close on an idle Sub-Agent directly via `close_agent` MUST succeed (`agent_role ==
    // "sub_agent"`) while leaving its parent Main Agent `lead` untouched!
    let sp_idle_sub = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "idle-sub",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp_idle_sub.status.success());
    let direct_sub = claude.call_tool(130, "close_agent", json!({"to": "idle-sub"}));
    assert_ne!(
        direct_sub["result"]["isError"], true,
        "direct close of idle sub-agent failed: {direct_sub}"
    );
    assert_eq!(
        direct_sub["result"]["structuredContent"]["data"]["status"],
        "closed"
    );
    assert_eq!(
        direct_sub["result"]["structuredContent"]["data"]["agent_role"],
        "sub_agent"
    );
    assert!(
        !sb.log_lines("herdr_closes.log")
            .iter()
            .any(|c| c.contains("w1:p1") || c.contains("tab-1")),
        "closing idle sub-agent must not touch parent lead"
    );
    // Clear close log before testing refusal invariants below.
    let _ = fs::remove_file(sb.mock_state.join("herdr_closes.log"));

    // Direct close on idle `lead` WITH an idle owned sub-agent (`sub-work`) succeeds cleanly
    // only after `sub-work` is idle; if `sub-work` is working, `lead` refuses direct close!
    let sp_sub = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "sub-work",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp_sub.status.success());
    let sub_pane = parse_json_stdout(&sp_sub)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_herdr_status(&sub_pane, "working");
    let lead_with_working_sub = claude.call_tool(14, "close_agent", json!({"to": "lead"}));
    assert_eq!(lead_with_working_sub["result"]["isError"], true);
    let lw_data = &lead_with_working_sub["result"]["structuredContent"]["data"];
    assert_eq!(lw_data["status"], "confirmation_required");
    assert_eq!(lw_data["impact"]["working_subagent_count"], 1);
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);

    // Snapshot expiry check using short TTL config.
    fs::write(
        sb.state_dir.join("test_close_config.json"),
        json!({"snapshot_ttl_ms": 80}).to_string(),
    )
    .unwrap();
    let short_preview = claude.call_tool(15, "close_agent", json!({"to": "lead"}));
    let expired_snap = short_preview["result"]["structuredContent"]["data"]["confirm_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    thread::sleep(Duration::from_millis(130));
    let expired_force = claude.call_tool(
        16,
        "close_agent",
        json!({"to": "lead", "force": true, "confirm_snapshot_id": expired_snap}),
    );
    assert_eq!(expired_force["result"]["isError"], true);
    assert_eq!(
        expired_force["result"]["structuredContent"]["error"]["code"],
        "request_expired"
    );
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);
    fs::remove_file(sb.state_dir.join("test_close_config.json")).unwrap();

    // 4. Impact drift re-verification: preview `lead` -> snapshot `cls_1` -> enqueue new
    //    pending management message onto `lead` -> force with `cls_1` MUST be refused with
    //    `impact_changed` & 0 host closes + fresh `cls_2` -> force with `cls_2` SUCCEEDS!
    sb.set_herdr_status("w1:p1", "working");
    let preview1 = claude.call_tool(17, "close_agent", json!({"to": "lead"}));
    assert_eq!(preview1["result"]["isError"], true);
    let snap1 = preview1["result"]["structuredContent"]["data"]["confirm_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        preview1["result"]["structuredContent"]["data"]["impact"]["pending_queue_items"]
            .as_array()
            .map_or(0, Vec::len),
        0
    );

    // Mutate live impact by enqueuing a pending management message onto working `lead`!
    let queued_send = claude.call_tool(
        18,
        "send_message",
        json!({"to": "lead", "body": "new pending task after preview"}),
    );
    assert_ne!(queued_send["result"]["isError"], true);

    let drifted = claude.call_tool(
        19,
        "close_agent",
        json!({"to": "lead", "force": true, "confirm_snapshot_id": snap1}),
    );
    assert_eq!(drifted["result"]["isError"], true);
    assert_eq!(
        drifted["result"]["structuredContent"]["data"]["status"],
        "impact_changed"
    );
    assert_eq!(
        drifted["result"]["structuredContent"]["error"]["code"],
        "operation_conflict"
    );
    assert_eq!(
        drifted["result"]["structuredContent"]["data"]["impact"]["pending_queue_items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let snap2 = drifted["result"]["structuredContent"]["data"]["confirm_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(snap1, snap2);
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);

    // Execute confirmed force close with fresh `snap2` -> SUCCEEDS (closes `sub-work` + `lead`)!
    let closed_ok = claude.call_tool(
        20,
        "close_agent",
        json!({"to": "lead", "force": true, "confirm_snapshot_id": snap2}),
    );
    assert_ne!(
        closed_ok["result"]["isError"], true,
        "confirmed force close failed: {closed_ok}"
    );
    let closed_data = &closed_ok["result"]["structuredContent"]["data"];
    assert_eq!(closed_data["status"], "closed");
    assert_eq!(closed_data["all_succeeded"], true);
    assert_eq!(
        closed_data["subagent_outcomes"].as_array().unwrap().len(),
        1
    );
    assert_eq!(closed_data["subagent_outcomes"][0]["outcome"], "closed");
    assert_eq!(closed_data["target_outcome"]["outcome"], "closed");

    // Replaying consumed `snap2` fails cleanly.
    let replay_snap = claude.call_tool(
        21,
        "close_agent",
        json!({"to": "lead", "force": true, "confirm_snapshot_id": snap2}),
    );
    assert_eq!(replay_snap["result"]["isError"], true);

    // Direct close on confirmed-idle `peer` via CLI (`patmat manage close peer --json`).
    let peer_direct = sb.run_manage(&["manage", "close", "peer", "--json"], None);
    assert!(
        peer_direct.status.success(),
        "direct CLI close of idle peer failed: stdout={} stderr={}",
        String::from_utf8_lossy(&peer_direct.stdout),
        String::from_utf8_lossy(&peer_direct.stderr)
    );
    let peer_doc = parse_json_stdout(&peer_direct);
    assert_eq!(peer_doc["ok"], true);
    assert_eq!(peer_doc["data"]["status"], "closed");

    claude.close();
    // Byte-level zero-draft-leak verification across ALL state files, SQLite, WAL, logs!
    assert_zero_canary_in_state_and_logs(&sb, &[HC_DRAFT_CANARY, HERDR_DRAFT_CANARY]);
}

// ---------------------------------------------------------------------------
// AC2: Stale close, parent vs management turn/queue/unknown boundary,
//      ordinary peer isolation, ambiguous-origin auth before discovery/screen,
//      `--yes` forbidden, and legacy daemon capability fail-closed
// ---------------------------------------------------------------------------

#[test]
fn ac2_stale_close_parent_management_boundary_peer_auth_ambiguous_origin_yes_and_legacy_daemon() {
    let sb = CloseSandbox::new("pm38-ac2-");
    sb.setup_desktop_clients();

    // 1. `--yes` and `-y` strictly forbidden on `patmat manage close` (exit 2, ZERO host calls!).
    for flag in ["--yes", "-y"] {
        let out = sb.run_manage(&["manage", "close", "lead", flag], None);
        assert_eq!(out.status.code(), Some(2), "{flag} must exit 2");
    }
    // `--confirm-snapshot` without `--force` rejected before IPC.
    let no_force = sb.run_manage(
        &[
            "manage",
            "close",
            "lead",
            "--confirm-snapshot",
            "cls_0123456789abcdef0123456789abcdef",
            "--json",
        ],
        None,
    );
    assert!(!no_force.status.success());
    assert_eq!(
        parse_json_stdout(&no_force)["error"]["code"],
        "invalid_argument"
    );
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);

    // 2. Ambiguous-origin `deepseek-desktop` upgraded to `full`: MUST require local confirmation
    //    BEFORE discovery/screen/host close!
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
    let reads_before = sb.log_lines("herdr_reads.log").len();
    let mut ds_full = sb.spawn_manage_mcp("deepseek-desktop");
    let _ = ds_full.initialize();
    let denied = ds_full.call_tool(2, "close_agent", json!({"to": "peer"}));
    assert_eq!(denied["result"]["isError"], true);
    assert_eq!(
        denied["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    assert_eq!(
        sb.log_lines("herdr_reads.log").len(),
        reads_before,
        "denied ambiguous-origin close_agent MUST NOT read screens or discover"
    );
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);
    ds_full.close();
    fs::write(
        sb.state_dir.join("test_sensitive_auth_policy.json"),
        json!({"mode": "approve"}).to_string(),
    )
    .unwrap();

    // Once approved, ambiguous-origin `deepseek-desktop` passes auth and reaches live inspection!
    sb.set_herdr_status("w1:p2", "working");
    let mut ds_approved = sb.spawn_manage_mcp("deepseek-desktop");
    let _ = ds_approved.initialize();
    let approved_prev = ds_approved.call_tool(3, "close_agent", json!({"to": "peer"}));
    assert_eq!(
        approved_prev["result"]["structuredContent"]["data"]["status"],
        "confirmation_required"
    );
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);
    ds_approved.close();
    sb.set_herdr_status("w1:p2", "idle");

    // 3. Stale close (by `instance:<old>` AND by name + old snapshot) after same-name replacement
    //    on the EXACT same pane MUST fail closed (`stale_instance`) with ZERO host closes!
    let mut claude = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude.initialize();

    sb.set_herdr_status("w1:p1", "working");
    let prev = claude.call_tool(10, "close_agent", json!({"to": "lead"}));
    let old_lead_inst = prev["result"]["structuredContent"]["data"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let old_snap = prev["result"]["structuredContent"]["data"]["confirm_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Replace `lead` on exact same pane `w1:p1` with new session & terminal incarnation!
    sb.add_or_replace_herdr_agent(
        "w1:p1",
        "lead",
        "sess-lead-replaced-2",
        "term_lead_replaced_2",
        "working",
    );

    let stale_by_id = claude.call_tool(
        11,
        "close_agent",
        json!({"to": format!("instance:{old_lead_inst}")}),
    );
    assert_eq!(stale_by_id["result"]["isError"], true);
    assert!(
        matches!(
            stale_by_id["result"]["structuredContent"]["error"]["code"].as_str(),
            Some("stale_instance" | "target_gone" | "target_not_found")
        ),
        "unexpected stale error: {stale_by_id}"
    );

    let stale_by_name_snap = claude.call_tool(
        12,
        "close_agent",
        json!({"to": "lead", "force": true, "confirm_snapshot_id": old_snap}),
    );
    assert_eq!(stale_by_name_snap["result"]["isError"], true);
    assert_eq!(
        stale_by_name_snap["result"]["structuredContent"]["error"]["code"],
        "stale_instance"
    );
    assert_eq!(
        sb.log_lines("herdr_closes.log").len(),
        0,
        "stale close must NEVER close replacement instance"
    );

    // 4. Parent vs Management boundary on sub-agent:
    //    - Parent `lead` spawns `sub-m`.
    //    - Management starts a turn on `sub-m` -> parent `dismiss --force` MUST be rejected
    //      (`not_authorized`, exit 9, 0 closes)!
    //    - Ordinary `peer` trying `dismiss --force` on `lead` or `sub-m` -> rejected!
    sb.set_herdr_status("w1:p1", "idle");
    let sp = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "sub-m",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sub_pane = parse_json_stdout(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mgmt_turn = claude.call_tool(
        13,
        "send_message",
        json!({"to": "sub-m", "body": "management turn"}),
    );
    assert_ne!(mgmt_turn["result"]["isError"], true);
    let mgmt_ask_id = mgmt_turn["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let parent_force_dismiss =
        sb.run_herdr_as("w1:p1", &["dismiss", "sub-m", "--force", "--json"], None);
    assert_eq!(parent_force_dismiss.status.code(), Some(9));
    assert_eq!(
        parse_json_stdout(&parent_force_dismiss)["error"]["code"],
        "not_authorized"
    );
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);

    // Ordinary peer cannot close Main Agent `lead` or another parent's sub-agent `sub-m`!
    for forbidden_target in ["lead", "sub-m"] {
        let peer_dismiss = sb.run_herdr_as(
            "w1:p2",
            &["dismiss", forbidden_target, "--force", "--json"],
            None,
        );
        assert!(!peer_dismiss.status.success());
        assert!(matches!(
            parse_json_stdout(&peer_dismiss)["error"]["code"].as_str(),
            Some("not_parent" | "not_authorized")
        ));
    }
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);

    // Reply to finish management turn, then trigger a management `delivery_unknown` item on `sub-m`
    // and verify parent STILL cannot `dismiss --force` while management `delivery_unknown` is open!
    let rep = sb.run_herdr_as(
        &sub_pane,
        &["reply", &mgmt_ask_id, "--json"],
        Some("done with management turn"),
    );
    assert!(rep.status.success());
    sb.set_herdr_status(&sub_pane, "idle");

    fs::write(
        sb.mock_state
            .join(format!("prompt_stalled_once_{sub_pane}")),
        "1",
    )
    .unwrap();
    let unk_send = claude.call_tool(
        14,
        "send_message",
        json!({"to": "sub-m", "body": "stalled management task"}),
    );
    assert_eq!(unk_send["result"]["isError"], true);
    assert_eq!(
        unk_send["result"]["structuredContent"]["error"]["code"],
        "delivery_unknown"
    );

    let parent_force_during_unk =
        sb.run_herdr_as("w1:p1", &["dismiss", "sub-m", "--force", "--json"], None);
    assert_eq!(parent_force_during_unk.status.code(), Some(9));
    assert_eq!(
        parse_json_stdout(&parent_force_during_unk)["error"]["code"],
        "not_authorized"
    );
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);

    // Management force-closing `sub-m` while `delivery_unknown` is unresolved MUST report
    // `delivery_unknown_target_closed` and preserve `delivery_queue.state == 'delivery_unknown'`!
    let unk_preview = claude.call_tool(15, "close_agent", json!({"to": "sub-m"}));
    assert_eq!(unk_preview["result"]["isError"], true);
    let unk_snap = unk_preview["result"]["structuredContent"]["data"]["confirm_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sub_m_inst = unk_preview["result"]["structuredContent"]["data"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let unk_close = claude.call_tool(
        16,
        "close_agent",
        json!({"to": "sub-m", "force": true, "confirm_snapshot_id": unk_snap}),
    );
    assert_ne!(
        unk_close["result"]["isError"], true,
        "close sub-m failed: {unk_close}"
    );
    let unk_affected = unk_close["result"]["structuredContent"]["data"]["affected_tasks"]
        .as_array()
        .unwrap();
    assert!(
        unk_affected
            .iter()
            .any(|t| t["actual_outcome"] == "delivery_unknown_target_closed"),
        "expected delivery_unknown_target_closed outcome: {unk_affected:?}"
    );
    {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        let unk_count: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM delivery_queue WHERE target_instance_id = ?1 AND state = 'delivery_unknown'",
                [&sub_m_inst],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            unk_count, 1,
            "closing target must preserve original delivery_unknown evidence in SQLite"
        );
    }

    claude.close();

    // 5. Legacy daemon without `management.close_agent.v1` MUST fail closed cleanly!
    let legacy_dir = tempfile::Builder::new()
        .prefix("pm38-leg-")
        .tempdir_in(if cfg!(target_os = "macos") {
            std::path::PathBuf::from("/private/tmp")
        } else if cfg!(unix) {
            std::path::PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        })
        .unwrap();
    fs::set_permissions(legacy_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let legacy_sock = legacy_dir.path().join("legacy.sock");
    let listener = UnixListener::bind(&legacy_sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop_flag);
    let srv = thread::spawn(move || {
        let caps: Vec<String> = DAEMON_CAPABILITIES
            .iter()
            .copied()
            .filter(|c| *c != capability::MANAGEMENT_CLOSE_AGENT_V1)
            .map(str::to_string)
            .collect();
        while !stop_c.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut writer = BufWriter::new(stream);
                    while let Ok(Some(raw)) = read_frame(&mut reader, MAX_FRAME_BYTES) {
                        if let Ok(req) = parse_request(&raw) {
                            let resp = if req.method == "hello" {
                                RpcResponse::ok(
                                    req.id,
                                    serde_json::to_value(HelloResult {
                                        proto: PROTO_VERSION,
                                        daemon_version: "0.1.0-legacy".into(),
                                        schema_version: 5,
                                        daemon_id: "d_legacy".into(),
                                        pid: std::process::id(),
                                        max_frame_bytes: MAX_FRAME_BYTES,
                                        build_revision: None,
                                        daemon_executable: None,
                                        daemon_binary_sha256: None,
                                        capabilities: caps.clone(),
                                    })
                                    .unwrap(),
                                )
                            } else {
                                RpcResponse::err(
                                    req.id,
                                    RpcError::new(rpc_code::UNKNOWN_METHOD, "legacy daemon"),
                                )
                            };
                            let bytes = serde_json::to_vec(&resp).unwrap();
                            let _ = write_frame(&mut writer, &bytes);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut legacy_cmd = sb.cmd(&["manage", "close", "lead", "--json"]);
    legacy_cmd.env("PATMAT_SOCKET", &legacy_sock);
    let legacy_out = run_cmd_with_stdin(legacy_cmd, None);
    stop_flag.store(true, Ordering::SeqCst);
    let _ = UnixStream::connect(&legacy_sock);
    let _ = srv.join();
    assert_eq!(legacy_out.status.code(), Some(12));
    let legacy_doc = parse_json_stdout(&legacy_out);
    assert_eq!(legacy_doc["error"]["code"], "daemon_capability_unsupported");
}

// ---------------------------------------------------------------------------
// AC3: Main Agent close & confirmed true parent exit (reconcile + background
//      monitor with zero RPC calls & disconnected clients, herdr + hc):
//      owned sub-agents, partial failure, waiters, originator notifications,
//      delivery_unknown preservation, independent colleagues, orphan reservations
// ---------------------------------------------------------------------------

#[test]
fn ac3_main_close_and_confirmed_parent_exit_cascade_waiters_originators_partial_failure_and_colleagues()
 {
    let sb = CloseSandbox::new("pm38-ac3-");
    sb.setup_desktop_clients();

    // 1. Setup on `herdr`: Main Agent `lead` spawns owned `worker1` and `worker2`.
    //    Independent colleague `peer` gets an independent management delegation.
    let sp1 = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "worker1",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp1.status.success());
    let w1_pane = parse_json_stdout(&sp1)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    let sp2 = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "worker2",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp2.status.success());
    let w2_pane = parse_json_stdout(&sp2)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut claude = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude.initialize();

    // Independent colleague `peer` receives its own management task (MUST keep running!).
    let peer_task = claude.call_tool(
        10,
        "send_message",
        json!({"to": "peer", "body": "independent colleague task"}),
    );
    assert_ne!(peer_task["result"]["isError"], true);

    // Management sends an active turn to `worker2` with a secret body (MUST NOT leak to parent/peer!)
    const MGMT_SECRET_BODY: &str = "MGMT_PRIVATE_BODY_NEVER_LEAK_38";
    let w2_mgmt = claude.call_tool(
        11,
        "send_message",
        json!({"to": "worker2", "body": MGMT_SECRET_BODY}),
    );
    assert_ne!(w2_mgmt["result"]["isError"], true);
    let w2_mgmt_id = w2_mgmt["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Peer sends a queued `tell` to working Main Agent `lead` (will be `ended_target_gone` &
    // notify live originator `peer` when `lead` closes).
    sb.set_herdr_status("w1:p1", "working");
    let peer_tell = sb.run_herdr_as(
        "w1:p2",
        &["tell", "lead", "--json"],
        Some("queued notice from peer to lead"),
    );
    assert!(
        peer_tell.status.success(),
        "peer tell lead failed: {}",
        String::from_utf8_lossy(&peer_tell.stderr)
    );
    let peer_tell_id = parse_json_stdout(&peer_tell)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Also make `worker1` have an active turn from `lead`.
    let w1_ask = sb.run_herdr_as(
        "w1:p1",
        &["ask", "worker1", "-s", "subtask 1", "--json"],
        Some("work on worker1"),
    );
    assert!(w1_ask.status.success());

    // Start a blocked `patmat manage result <w2_mgmt_id> --wait 10 --json` waiter thread!
    let mut waiter_cmd = sb.cmd(&["manage", "result", &w2_mgmt_id, "--wait", "10", "--json"]);
    waiter_cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let waiter_start = Instant::now();
    let waiter_handle = thread::spawn(move || waiter_cmd.output().unwrap());
    thread::sleep(Duration::from_millis(180));

    // Inject close failure ONLY on `worker1` so closing `lead` produces a TRUE partial failure!
    fs::write(sb.mock_state.join(format!("fail_close_{w1_pane}")), "1").unwrap();

    // Preview `lead` -> get snapshot -> confirmed force close!
    let preview = claude.call_tool(12, "close_agent", json!({"to": "lead"}));
    assert_eq!(preview["result"]["isError"], true);
    let snap = preview["result"]["structuredContent"]["data"]["confirm_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    let partial = claude.call_tool(
        13,
        "close_agent",
        json!({"to": "lead", "force": true, "confirm_snapshot_id": snap}),
    );
    assert_eq!(
        partial["result"]["isError"], true,
        "partial close failure MUST report error, never false full success"
    );
    let pdata = &partial["result"]["structuredContent"]["data"];
    assert_eq!(pdata["status"], "partial_failure");
    assert_eq!(pdata["all_succeeded"], false);
    assert_eq!(pdata["target_outcome"]["outcome"], "closed");

    let sub_outcomes = pdata["subagent_outcomes"].as_array().unwrap();
    let w1_out = sub_outcomes
        .iter()
        .find(|o| o["pane_id"] == w1_pane)
        .expect("worker1 outcome present");
    let w2_out = sub_outcomes
        .iter()
        .find(|o| o["pane_id"] == w2_pane)
        .expect("worker2 outcome present");
    assert_eq!(w1_out["outcome"], "failed");
    assert_eq!(w2_out["outcome"], "closed");

    // Verify affected_tasks reports per-item actual outcomes (worker1's task unchanged_close_failed;
    // worker2's turn_exited and peer_tell queue_ended_target_gone!).
    let affected = pdata["affected_tasks"].as_array().unwrap();
    assert!(
        affected.iter().any(|t| {
            t["target_instance_id"] == w1_out["instance_id"]
                && t["actual_outcome"] == "unchanged_close_failed"
        }),
        "worker1 tasks must report unchanged_close_failed: {affected:?}"
    );
    assert!(
        affected
            .iter()
            .any(|t| t["task_id"] == w2_mgmt_id && t["actual_outcome"] == "turn_exited"),
        "worker2 management turn must report turn_exited: {affected:?}"
    );
    assert!(
        affected
            .iter()
            .any(|t| t["task_id"] == peer_tell_id
                && t["actual_outcome"] == "queue_ended_target_gone"),
        "peer queued tell must report queue_ended_target_gone: {affected:?}"
    );

    // Blocked management waiter MUST wake quickly (far below 10s timeout) with `exited`!
    let waiter_out = waiter_handle.join().unwrap();
    assert!(
        waiter_start.elapsed() < Duration::from_secs(5),
        "blocked waiter did not wake promptly on close!"
    );
    let waiter_doc = parse_json_stdout(&waiter_out);
    assert_eq!(waiter_doc["data"]["result_availability"], "exited");

    // FIX-10: Earlier `send_message` transitioned `peer` (`w1:p2`) to `"working"`, so the
    // `tell` `target_closed` notice is input-protected (`originator_notified == "pending"`, 0
    // closed notices delivered while `peer` is working), then delivers once `peer` becomes `idle`!
    assert!(
        affected
            .iter()
            .any(|t| { t["task_id"] == peer_tell_id && t["originator_notified"] == "pending" }),
        "working peer originator must defer tell target_closed notice as pending: {affected:?}"
    );
    let peer_closed_while_working = sb
        .herdr_deliveries()
        .into_iter()
        .filter(|d| {
            d["pane"] == "w1:p2"
                && d["text"].as_str().is_some_and(|txt| {
                    txt.contains("[pat&mat closed") && txt.contains(&peer_tell_id)
                })
        })
        .count();
    assert_eq!(
        peer_closed_while_working, 0,
        "working peer must NOT receive target_closed notice before becoming idle"
    );

    sb.set_herdr_status("w1:p2", "idle");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut peer_delivered = false;
    while Instant::now() < deadline {
        if sb.herdr_deliveries().iter().any(|d| {
            d["pane"] == "w1:p2"
                && d["text"].as_str().is_some_and(|txt| {
                    txt.contains("[pat&mat closed") && txt.contains(&peer_tell_id)
                })
        }) {
            peer_delivered = true;
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let deliveries = sb.herdr_deliveries();
    let peer_deliveries: Vec<&str> = deliveries
        .iter()
        .filter(|d| d["pane"] == "w1:p2")
        .filter_map(|d| d["text"].as_str())
        .collect();
    assert!(
        peer_delivered,
        "live originator peer must receive closed outcome notice for {peer_tell_id} once idle: {peer_deliveries:?}"
    );
    assert!(
        !peer_deliveries
            .iter()
            .any(|txt| txt.contains(MGMT_SECRET_BODY)),
        "management secret body must NEVER leak to peer!"
    );

    // Independent colleague `peer` MUST NOT have been closed!
    let closes = sb.log_lines("herdr_closes.log");
    assert!(
        !closes
            .iter()
            .any(|c| c.contains("w1:p2") || c.contains("tab-2")),
        "independent colleague peer must remain running untouched: {closes:?}"
    );

    // Verify SQLite truth: `worker1` (close failed) STILL has `ended_at IS NULL`, whereas
    // `worker2` and `lead` have `ended_at IS NOT NULL`!
    {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        let w1_inst = store
            .get_instance(w1_out["instance_id"].as_str().unwrap())
            .unwrap()
            .unwrap();
        assert!(
            w1_inst.ended_at.is_none(),
            "failed-close worker1 must NOT be marked ended in SQLite"
        );
        let w2_inst = store
            .get_instance(w2_out["instance_id"].as_str().unwrap())
            .unwrap()
            .unwrap();
        assert!(w2_inst.ended_at.is_some());
    }

    claude.close();
    fs::remove_file(sb.mock_state.join(format!("fail_close_{w1_pane}"))).unwrap();

    // 1b. Reconciliation-triggered parent exit cleanup (WITHOUT background monitor):
    //     `lead` is already closed while `worker1` survived due to injected close failure.
    //     Calling `patmat manage who` reconciles and immediately cleans up orphaned `worker1`!
    let reconcile_who = sb.run_manage(&["manage", "who", "--json"], None);
    assert!(reconcile_who.status.success());
    let agents_after_reconcile: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    assert!(
        !agents_after_reconcile["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["pane_id"] == w1_pane),
        "reconciliation after confirmed parent exit must clean up surviving owned child worker1"
    );

    // 2. Confirmed TRUE parent exit with background monitor active (`poll_interval_ms: 80`),
    //    ZERO RPC calls, ALL management clients disconnected — across BOTH `herdr` and `hc`!
    sb.stop_daemon();
    fs::write(
        sb.state_dir.join("test_parent_monitor_config.json"),
        json!({"poll_interval_ms": 80}).to_string(),
    )
    .unwrap();

    // Add a fresh `boss` Main Agent on `herdr` `w1:p3`, spawn owned `sub-boss`, and on `hc`
    // spawn owned `hc-sub` under `hc-main` (`t1`).
    sb.add_or_replace_herdr_agent("w1:p3", "boss", "sess-boss-1", "term_boss_1", "idle");
    let sp_boss = sb.run_herdr_as(
        "w1:p3",
        &[
            "spawn",
            "claude",
            "--name",
            "sub-boss",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp_boss.status.success());
    let sub_boss_pane = parse_json_stdout(&sp_boss)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sub_boss_inst = parse_json_stdout(&sp_boss)["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    let sp_hc = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "claude",
            "--name",
            "hc-sub",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp_hc.status.success());
    let hc_sub_addr = parse_json_stdout(&sp_hc)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Peer asks Main Agent `boss` AND management sends an active turn to owned `sub-boss`
    // (then disconnects before `boss` exits), with a blocked peer waiter on `boss` and a blocked
    // management waiter on `sub-boss`!
    let peer_ask = sb.run_herdr_as(
        "w1:p2",
        &["ask", "boss", "-s", "check boss", "--json"],
        Some("peer question for boss"),
    );
    assert!(
        peer_ask.status.success(),
        "peer ask boss failed: {}",
        String::from_utf8_lossy(&peer_ask.stderr)
    );
    let peer_ask_id = parse_json_stdout(&peer_ask)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut claude_part2 = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude_part2.initialize();
    let sub_boss_mgmt = claude_part2.call_tool(
        30,
        "send_message",
        json!({"to": "sub-boss", "body": "active turn on sub-boss before parent exits"}),
    );
    assert_ne!(sub_boss_mgmt["result"]["isError"], true);
    let sub_boss_mgmt_id = sub_boss_mgmt["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    claude_part2.close(); // disconnect ALL management clients before parent exits!

    // Seed an unverified orphan `spawn_reservation` under `boss` (NO `spawn_relations` row)
    // to prove confirmed parent exit NEVER auto-kills unverified orphan reservations!
    let boss_inst_id = {
        let mut store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        let rel = store
            .get_active_spawn_relation(&sub_boss_inst)
            .unwrap()
            .unwrap();
        let parent_inst = store
            .get_instance(&rel.parent_instance_id)
            .unwrap()
            .unwrap();
        let resv = store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: "op_77777777777777777777777777777777",
                    parent_instance_id: &parent_inst.instance_id,
                    session_id: &parent_inst.session_id,
                    kind: "claude",
                    worktree_root: None,
                    is_write_task: false,
                    canonical_args: b"{\"name\":\"orphan-r\"}",
                    now_ms: 1_700_000_005_000,
                },
                &ConcurrencyConfig::default(),
                || [0x77; 16],
            )
            .unwrap();
        if let SpawnAdmission::Reserved { reservation, .. } = resv {
            store
                .mark_spawn_reservation_state(
                    &reservation.reservation_id,
                    SpawnReservationState::Orphan,
                    Some("w1:p99"),
                    1_700_000_005_001,
                )
                .unwrap();
        }
        parent_inst.instance_id
    };
    let _ = boss_inst_id;

    let mut peer_waiter_cmd = sb.cmd(&["result", &peer_ask_id, "--wait", "10", "--json"]);
    peer_waiter_cmd
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p2")
        .env("HERDR_SOCKET_PATH", &sb.herdr_sock)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let peer_wait_start = Instant::now();
    let peer_wait_handle = thread::spawn(move || peer_waiter_cmd.output().unwrap());
    let mut mgmt_waiter_cmd = sb.cmd(&[
        "manage",
        "result",
        &sub_boss_mgmt_id,
        "--wait",
        "10",
        "--json",
    ]);
    mgmt_waiter_cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mgmt_wait_handle = thread::spawn(move || mgmt_waiter_cmd.output().unwrap());
    thread::sleep(Duration::from_millis(150));

    // Confirm TRUE parent exit on BOTH hosts (no management clients connected, no RPC calls!):
    sb.remove_herdr_agent("w1:p3");
    sb.remove_hc_terminal("t1");

    // Wait up to 4s for the background monitor to detect & cascade-clean BOTH owned sub-agents!
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let h_closes = sb.log_lines("herdr_closes.log");
        let hc_kills = sb.log_lines("hc_kills.log");
        let sub_boss_gone = {
            let doc: Value = serde_json::from_str(
                &fs::read_to_string(sb.mock_state.join("agents.json")).unwrap(),
            )
            .unwrap();
            !doc["result"]["agents"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["pane_id"] == sub_boss_pane)
        };
        if sub_boss_gone && hc_kills.contains(&hc_sub_addr) && !h_closes.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "background parent-exit monitor did not clean up owned sub-agents in time! herdr_closes={h_closes:?} hc_kills={hc_kills:?}"
        );
        thread::sleep(Duration::from_millis(40));
    }

    // Blocked peer waiter (on `boss`) AND management waiter (on `sub-boss`) MUST wake promptly!
    let peer_wait_out = peer_wait_handle.join().unwrap();
    let mgmt_wait_out = mgmt_wait_handle.join().unwrap();
    assert!(
        peer_wait_start.elapsed() < Duration::from_secs(5),
        "waiters did not wake promptly after parent exit!"
    );
    let peer_wait_doc = parse_json_stdout(&peer_wait_out);
    assert_eq!(peer_wait_doc["data"]["result_availability"], "exited");
    let mgmt_wait_doc = parse_json_stdout(&mgmt_wait_out);
    assert_eq!(mgmt_wait_doc["data"]["result_availability"], "exited");

    // Independent colleague `peer` MUST stay live, and unverified orphan `w1:p99` MUST NOT be closed!
    let final_closes = sb.log_lines("herdr_closes.log");
    assert!(!final_closes.iter().any(|c| c.contains("w1:p2")));
    assert!(
        !final_closes.iter().any(|c| c.contains("w1:p99")),
        "unverified orphan spawn_reservation must NEVER be auto-killed: {final_closes:?}"
    );
}

// ---------------------------------------------------------------------------
// AC4: Management disconnect, temporary host unreachable, hc transient shell,
//      same-name parent/child rebuild, and close racing send / cancel barriers
// ---------------------------------------------------------------------------

#[test]
fn ac4_disconnect_unreachable_rebuild_and_concurrent_close_send_cancel_races() {
    let sb = CloseSandbox::new("pm38-ac4-");
    fs::write(
        sb.state_dir.join("test_parent_monitor_config.json"),
        json!({"poll_interval_ms": 80}).to_string(),
    )
    .unwrap();
    sb.setup_desktop_clients();

    // Spawn owned sub-agent on `herdr` (`lead` -> `sub1`) and on `hc` (`hc-main` -> `hc-sub`).
    let sp_h = sb.run_herdr_as(
        "w1:p1",
        &["spawn", "claude", "--name", "sub1", "--no-prompt", "--json"],
        None,
    );
    assert!(sp_h.status.success());
    let sub1_pane = parse_json_stdout(&sp_h)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sub1_inst = parse_json_stdout(&sp_h)["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    let sp_hc = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "claude",
            "--name",
            "hc-sub",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp_hc.status.success());
    let hc_sub_addr = parse_json_stdout(&sp_hc)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Management MCP disconnect & CLI session end MUST NEVER trigger cascade cleanup!
    let mut claude = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude.initialize();
    let _ = claude.call_tool(2, "list_agents", json!({}));
    claude.close(); // abrupt MCP disconnect

    sb.run_manage_session_start_and_stop_in_pty();

    thread::sleep(Duration::from_millis(280));
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);
    assert_eq!(sb.log_lines("hc_kills.log").len(), 0);

    // 2. Temporary host unreachable (`herdr` & `hc`) AND `hc` transient foreground shell
    //    MUST NEVER trigger cascade cleanup even while background monitor polls!
    fs::write(sb.mock_state.join("herdr_unreachable"), "1").unwrap();
    fs::write(sb.mock_state.join("hc_unreachable"), "1").unwrap();
    thread::sleep(Duration::from_millis(320));
    assert_eq!(
        sb.log_lines("herdr_closes.log").len(),
        0,
        "temporary herdr unreachable must NEVER trigger cascade cleanup"
    );
    assert_eq!(
        sb.log_lines("hc_kills.log").len(),
        0,
        "temporary hc unreachable must NEVER trigger cascade cleanup"
    );
    fs::remove_file(sb.mock_state.join("herdr_unreachable")).unwrap();
    fs::remove_file(sb.mock_state.join("hc_unreachable")).unwrap();

    // Mask `hc-main` with a transient `bash` foreground command (no agent status) for 300ms:
    sb.set_hc_foreground_shell("t1", "bash", false);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(
        sb.log_lines("hc_kills.log").len(),
        0,
        "hc transient foreground command must NEVER trigger cascade cleanup"
    );
    sb.set_hc_foreground_shell("t1", "claude", true);
    let _ = hc_sub_addr;

    // 3. Same-name parent & child rebuild:
    //    - Close `lead` (cascades to `sub1`).
    //    - Rebuild `lead` on exact same pane `w1:p1` and spawn new `sub1`.
    //    - Old `instance_id` closes fail closed, zero closes harm rebuilt instances, and old
    //      terminated tasks never resurrect onto rebuilt instances!
    let mut claude = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude.initialize();
    let old_lead_ask = claude.call_tool(
        10,
        "send_message",
        json!({"to": "lead", "body": "old task before rebuild"}),
    );
    assert_ne!(old_lead_ask["result"]["isError"], true);
    let old_task_id = old_lead_ask["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let prev_lead = claude.call_tool(11, "close_agent", json!({"to": "lead"}));
    let old_lead_inst = prev_lead["result"]["structuredContent"]["data"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let lead_snap = prev_lead["result"]["structuredContent"]["data"]["confirm_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let close_lead = claude.call_tool(
        12,
        "close_agent",
        json!({"to": "lead", "force": true, "confirm_snapshot_id": lead_snap}),
    );
    assert_ne!(close_lead["result"]["isError"], true);

    // Rebuild same-name `lead` on exact same pane `w1:p1` and spawn same-name `sub1`!
    let closes_after_first = sb.log_lines("herdr_closes.log").len();
    sb.add_or_replace_herdr_agent(
        "w1:p1",
        "lead",
        "sess-lead-rebuilt-99",
        "term_lead_99",
        "idle",
    );
    let sp_rebuilt = sb.run_herdr_as(
        "w1:p1",
        &["spawn", "claude", "--name", "sub1", "--no-prompt", "--json"],
        None,
    );
    assert!(sp_rebuilt.status.success());
    let rebuilt_sub_inst = parse_json_stdout(&sp_rebuilt)["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(rebuilt_sub_inst, sub1_inst);

    // Stale close targeting old `lead` or old `sub1` instance MUST fail closed with 0 new closes!
    for old_id in [&old_lead_inst, &sub1_inst] {
        let stale = claude.call_tool(
            13,
            "close_agent",
            json!({"to": format!("instance:{old_id}")}),
        );
        assert_eq!(stale["result"]["isError"], true);
    }
    thread::sleep(Duration::from_millis(220));
    assert_eq!(
        sb.log_lines("herdr_closes.log").len(),
        closes_after_first,
        "rebuilt same-name parent/child must remain completely untouched"
    );
    // Old task MUST remain exited and NEVER resurrect onto rebuilt `lead`!
    let old_res = claude.call_tool(
        14,
        "get_result",
        json!({"id": old_task_id, "wait_seconds": 0}),
    );
    assert_eq!(
        old_res["result"]["structuredContent"]["data"]["result_availability"],
        "exited"
    );
    let _ = sub1_pane;
    claude.close();

    // 4. Concurrency Barrier 1: `close_agent` racing `send_message` on idle `peer`!
    let barrier1 = Arc::new(Barrier::new(2));
    let bin = sb.patmat_bin();
    let path_env = sb.path_env();
    let home = sb.home_dir.clone();
    let mock_state = sb.mock_state.clone();
    let state_dir = sb.state_dir.clone();
    let config_dir = sb.config_dir.clone();
    let socket_path = sb.socket_path.clone();
    let mcp_log = sb.mcp_log.clone();

    let spawn_cli = |args: Vec<String>, stdin_body: Option<String>, b: Arc<Barrier>| {
        let bin = bin.clone();
        let path_env = path_env.clone();
        let home = home.clone();
        let mock_state = mock_state.clone();
        let state_dir = state_dir.clone();
        let config_dir = config_dir.clone();
        let socket_path = socket_path.clone();
        let mcp_log = mcp_log.clone();
        thread::spawn(move || {
            let mut c = Command::new(bin);
            c.args(&args);
            c.env_clear();
            c.env("PATH", path_env);
            c.env("HOME", home);
            c.env("MOCK_STATE", mock_state);
            c.env("PATMAT_TEST_MODE", "1");
            c.env("PATMAT_STATE_DIR", state_dir);
            c.env("PATMAT_CONFIG_DIR", config_dir);
            c.env("PATMAT_SOCKET", socket_path);
            c.env("PATMAT_MCP_LOG", mcp_log);
            b.wait();
            run_cmd_with_stdin(c, stdin_body.as_deref())
        })
    };

    let t_close = spawn_cli(
        vec![
            "manage".into(),
            "close".into(),
            "peer".into(),
            "--json".into(),
        ],
        None,
        Arc::clone(&barrier1),
    );
    let t_send = spawn_cli(
        vec![
            "manage".into(),
            "send".into(),
            "peer".into(),
            "--json".into(),
        ],
        Some("concurrent send racing close".into()),
        Arc::clone(&barrier1),
    );
    let close_out = t_close.join().unwrap();
    let send_out = t_send.join().unwrap();
    let close_doc = parse_json_stdout(&close_out);
    let send_doc = parse_json_stdout(&send_out);

    if close_out.status.success() {
        // Close won first: `send_message` MUST NOT succeed onto the closed instance!
        assert_eq!(close_doc["data"]["status"], "closed");
        assert!(
            !send_out.status.success(),
            "send_message must not succeed after close won the race: send={send_doc} close={close_doc}"
        );
    } else {
        // Send won first: `send_message` succeeded AND `close_agent` refused direct close!
        assert!(
            send_out.status.success(),
            "at least one of close/send must succeed: close={close_doc} send={send_doc}"
        );
        assert_eq!(close_doc["data"]["status"], "confirmation_required");
    }

    // 5. Concurrency Barrier 2: confirmed force `close_agent` racing `cancel_task` on a queued
    //    item targeting working `race-target`!
    sb.add_or_replace_herdr_agent(
        "w1:p4",
        "race-target",
        "sess-race-4",
        "term_race_4",
        "working",
    );
    let mut claude2 = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude2.initialize();
    let q_send = claude2.call_tool(
        20,
        "send_message",
        json!({"to": "race-target", "body": "queued item for close-vs-cancel race"}),
    );
    assert_ne!(q_send["result"]["isError"], true);
    let q_id = q_send["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Preview via CLI (same ManagementCli owner for the CLI force-close thread!)
    let prev_race = sb.run_manage(&["manage", "close", "race-target", "--json"], None);
    let race_snap = parse_json_stdout(&prev_race)["data"]["confirm_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    claude2.close();

    let barrier2 = Arc::new(Barrier::new(2));
    let t_force_close = spawn_cli(
        vec![
            "manage".into(),
            "close".into(),
            "race-target".into(),
            "--force".into(),
            "--confirm-snapshot".into(),
            race_snap,
            "--json".into(),
        ],
        None,
        Arc::clone(&barrier2),
    );
    let t_cancel = spawn_cli(
        vec![
            "manage".into(),
            "cancel".into(),
            q_id.clone(),
            "--json".into(),
        ],
        None,
        Arc::clone(&barrier2),
    );
    let fc_out = t_force_close.join().unwrap();
    let cancel_out = t_cancel.join().unwrap();
    let fc_doc = parse_json_stdout(&fc_out);
    let cancel_doc = parse_json_stdout(&cancel_out);

    let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
    let q_state: String = store
        .connection()
        .query_row(
            "SELECT state FROM delivery_queue WHERE message_id = ?1",
            [&q_id],
            |r| r.get(0),
        )
        .unwrap();

    let race_ended_at: Option<i64> = store
        .connection()
        .query_row(
            "SELECT ended_at FROM instances WHERE pane_id = 'w1:p4' ORDER BY first_seen_at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();

    if fc_out.status.success() {
        // Force close won first: queue item MUST be `ended_target_gone`, target marked ended,
        // and cancel MUST NOT succeed!
        assert_eq!(fc_doc["data"]["status"], "closed");
        assert_eq!(q_state, "ended_target_gone");
        assert!(race_ended_at.is_some());
        assert!(
            !cancel_out.status.success(),
            "cancel must fail after close finalized target: cancel={cancel_doc}"
        );
    } else {
        // Cancel won first: queue item MUST be `cancelled`, target STILL live, AND force close
        // MUST refuse with `impact_changed`!
        assert!(
            cancel_out.status.success(),
            "either close or cancel must win cleanly: fc={fc_doc} cancel={cancel_doc}"
        );
        assert_eq!(q_state, "cancelled");
        assert!(race_ended_at.is_none());
        assert_eq!(fc_doc["data"]["status"], "impact_changed");
    }
}

// ---------------------------------------------------------------------------
// FIX-06 (SPEC-2): Positive evidence required for parent-agent exit cleanup
// ---------------------------------------------------------------------------

#[test]
fn fix06_parent_verified_unverified_verified_zero_host_closes() {
    let sb = CloseSandbox::new("pm06-unv-");
    fs::write(
        sb.state_dir.join("test_parent_monitor_config.json"),
        json!({"poll_interval_ms": 60}).to_string(),
    )
    .unwrap();

    // 1. Both verified parents (`herdr` `lead` on `w1:p1`, `hc` `hc-main` on `t1`) spawn children.
    let sp_h = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "sub-h-unv",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        sp_h.status.success(),
        "herdr spawn failed: {}",
        String::from_utf8_lossy(&sp_h.stderr)
    );
    let sp_h_doc = parse_json_stdout(&sp_h);
    let sub_h_pane = sp_h_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let sub_h_inst = sp_h_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    let sp_hc = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "claude",
            "--name",
            "sub-hc-unv",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        sp_hc.status.success(),
        "hc spawn failed: {}",
        String::from_utf8_lossy(&sp_hc.stderr)
    );
    let sp_hc_doc = parse_json_stdout(&sp_hc);
    let sub_hc_addr = sp_hc_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let sub_hc_inst = sp_hc_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2a. First test `herdr` transient loss of `agent_session` (fallback to `host_terminal`) AND
    //     `hc` unverified (`identity_verified == false`):
    //    - `herdr`: clear `agent_session` on `w1:p1` (keeping `terminal_id`).
    //    - `hc`: clear `pid` / `created_ms` on `t1` while keeping `state: "live"`, `reported: true`, `claude`.
    sb.mutate_herdr_agents(|doc| {
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == "w1:p1" {
                a["agent_session"] = Value::Null;
            }
        }
    });
    sb.mutate_hc_terminals(|doc| {
        for t in doc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"] == "t1" {
                t["pid"] = Value::Null;
                t["created_ms"] = Value::Null;
                t["program"]["pid"] = Value::Null;
                t["foreground"]["pid"] = Value::Null;
            }
        }
    });

    // Let background parent-exit monitor poll multiple cycles AND run `manage who` reconciliation:
    // ZERO host closes are allowed while parent identity is transiently degraded/unverified!
    thread::sleep(Duration::from_millis(260));
    let who_deg = sb.run_manage(&["manage", "who", "--json"], None);
    assert!(who_deg.status.success());
    thread::sleep(Duration::from_millis(180));
    assert_eq!(
        sb.log_lines("herdr_closes.log").len(),
        0,
        "transiently degraded herdr parent (agent_session=null) MUST cause 0 host closes: {:?}",
        sb.log_lines("herdr_closes.log")
    );

    // 2b. Now also clear `terminal_id` on `w1:p1` so `herdr` reports `listed == true, identity_verified == false`:
    sb.mutate_herdr_agents(|doc| {
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == "w1:p1" {
                a["agent_session"] = Value::Null;
                a["terminal_id"] = Value::Null;
            }
        }
    });
    thread::sleep(Duration::from_millis(260));
    let who_unv = sb.run_manage(&["manage", "who", "--json"], None);
    assert!(who_unv.status.success());
    thread::sleep(Duration::from_millis(180));

    assert_eq!(
        sb.log_lines("herdr_closes.log").len(),
        0,
        "transiently unverified herdr parent (identity_verified=false) MUST cause 0 host closes: {:?}",
        sb.log_lines("herdr_closes.log")
    );
    assert_eq!(
        sb.log_lines("hc_kills.log").len(),
        0,
        "transiently unverified hc parent MUST cause 0 host kills: {:?}",
        sb.log_lines("hc_kills.log")
    );

    // 3. Recover BOTH parents back to verified (`verified -> unverified -> verified`).
    sb.mutate_herdr_agents(|doc| {
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == "w1:p1" {
                a["terminal_id"] = json!("term_lead_1");
                a["agent_session"] = json!({
                    "agent": "claude",
                    "source": "herdr:claude",
                    "kind": "id",
                    "value": "sess-lead-1"
                });
            }
        }
    });
    sb.mutate_hc_terminals(|doc| {
        for t in doc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"] == "t1" {
                t["pid"] = json!(4001);
                t["created_ms"] = json!(1_700_000_001_000i64);
                t["program"]["pid"] = json!(4001);
                t["foreground"]["pid"] = json!(4001);
            }
        }
    });

    thread::sleep(Duration::from_millis(260));
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);
    assert_eq!(sb.log_lines("hc_kills.log").len(), 0);

    // Both children remain live on hosts AND un-ended in SQLite!
    let live_herdr: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    assert!(
        live_herdr["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["pane_id"] == sub_h_pane),
        "herdr child must remain live after verified -> unverified -> verified"
    );
    let live_hc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("terminals.json")).unwrap())
            .unwrap();
    assert!(
        live_hc["result"]["terminals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["address"] == sub_hc_addr && t["state"] == "live"),
        "hc child must remain live after verified -> unverified -> verified"
    );

    let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
    assert!(
        store
            .get_instance(&sub_h_inst)
            .unwrap()
            .unwrap()
            .ended_at
            .is_none()
    );
    assert!(
        store
            .get_instance(&sub_hc_inst)
            .unwrap()
            .unwrap()
            .ended_at
            .is_none()
    );
}

#[test]
fn fix06_formal_dsh_reconnect_window_none_binding_zero_host_closes() {
    let sb = CloseSandbox::new("pm06-dsh-");

    // 1. Spawn a real child on `herdr` so it exists in both `agents.json` and SQLite.
    let sp = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "dsh-sub",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "spawn dsh-sub failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc = parse_json_stdout(&sp);
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let child_inst = sp_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Stop daemon and re-parent `dsh-owned-sub` under a formal `dsh` Main Agent (`kind = "dsh"`,
    // `incarnation_kind = "dsh_acp"`, `pane_id = "w1:p9"`) that currently has NO live ACP binding
    // in `state.dsh` (simulating the reconnect / deferred-reattach window where `dsh::inspect_if_dsh`
    // returns `None` while `w1:p9` is not in `herdr` `agents.json` and session `main` is running!).
    sb.stop_daemon();
    let dsh_parent_id = {
        let mut store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        let child_rec = store.get_instance(&child_inst).unwrap().unwrap();
        let dsh_parent = store
            .reconcile_instance(
                &child_rec.session_id,
                "w1:p9",
                "dsh",
                &patmat_core::identity::Incarnation {
                    kind: "dsh_acp".into(),
                    value: "dsh:1:sess-dsh-reconnect-1".into(),
                    source: "daemon:dsh_acp".into(),
                },
                Some("dsh-parent"),
                1_700_000_002_000,
                || [0xD5; 16],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE spawn_relations SET parent_instance_id = ?1 WHERE child_instance_id = ?2",
                (&dsh_parent.instance_id, &child_inst),
            )
            .unwrap();
        dsh_parent.instance_id
    };

    // Enable fast background parent-exit monitor and restart daemon.
    fs::write(
        sb.state_dir.join("test_parent_monitor_config.json"),
        json!({"poll_interval_ms": 60}).to_string(),
    )
    .unwrap();

    // Exercise BOTH active-parent background polling (`sweep_parent_exits_once`) AND
    // reconciliation (`manage who` -> `cleanup_confirmed_exited_parents`).
    let who1 = sb.run_manage(&["manage", "who", "--json"], None);
    assert!(who1.status.success());
    thread::sleep(Duration::from_millis(320));

    assert_eq!(
        sb.log_lines("herdr_closes.log").len(),
        0,
        "formal dsh parent with None ACP binding MUST NOT fall into pane-missing cleanup: {:?}",
        sb.log_lines("herdr_closes.log")
    );

    // Even if `dsh_parent` was marked ended in SQLite prior to reattach probing,
    // `cleanup_confirmed_exited_parents` MUST still treat `dsh::inspect_if_dsh == None`
    // as `HostUnreachable` and emit ZERO host closes!
    {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        store
            .connection()
            .execute(
                "UPDATE instances SET ended_at = 1700000010000 WHERE instance_id = ?1",
                [&dsh_parent_id],
            )
            .unwrap();
    }
    let who2 = sb.run_manage(&["manage", "who", "--json"], None);
    assert!(who2.status.success());
    thread::sleep(Duration::from_millis(240));

    assert_eq!(
        sb.log_lines("herdr_closes.log").len(),
        0,
        "ended-row dsh parent with None ACP binding MUST still defer with 0 host closes: {:?}",
        sb.log_lines("herdr_closes.log")
    );
    let agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    assert!(
        agents_doc["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["pane_id"] == child_pane),
        "dsh-owned child must remain live during dsh reconnect window"
    );
    let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
    assert!(
        store
            .get_instance(&child_inst)
            .unwrap()
            .unwrap()
            .ended_at
            .is_none()
    );
}

#[test]
fn fix06_verified_replacement_incarnation_reclaims_old_children_without_touching_new_incarnation() {
    let sb = CloseSandbox::new("pm06-rep-");
    fs::write(
        sb.state_dir.join("test_parent_monitor_config.json"),
        json!({"poll_interval_ms": 60}).to_string(),
    )
    .unwrap();

    // 1. Original parent `lead` (`w1:p1`, `sess-lead-1`) spawns owned `old-sub`.
    let sp = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "old-sub",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sp_doc = parse_json_stdout(&sp);
    let old_sub_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let old_sub_inst = sp_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let old_lead_inst = {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        store
            .get_active_spawn_relation(&old_sub_inst)
            .unwrap()
            .unwrap()
            .parent_instance_id
    };

    // 2. Replace `w1:p1` IN-PLACE with a reliably verified DIFFERENT incarnation (`sess-lead-2`).
    sb.add_or_replace_herdr_agent("w1:p1", "lead-v2", "sess-lead-2", "term_lead_2", "idle");

    // 3. Background monitor MUST detect the verified replacement incarnation and reclaim `old-sub`!
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let agents_doc: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
                .unwrap();
        let old_sub_gone = !agents_doc["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["pane_id"] == old_sub_pane);
        let closes = sb.log_lines("herdr_closes.log");
        let db_finalized = {
            let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
            store
                .get_instance(&old_sub_inst)
                .unwrap()
                .is_some_and(|i| i.ended_at.is_some())
                && store
                    .get_instance(&old_lead_inst)
                    .unwrap()
                    .is_some_and(|i| i.ended_at.is_some())
        };
        if old_sub_gone && !closes.is_empty() && db_finalized {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "verified replacement incarnation did not reclaim old-sub in time! closes={closes:?} old_sub_gone={old_sub_gone} db_finalized={db_finalized}"
        );
        thread::sleep(Duration::from_millis(40));
    }

    // Old parent's pane (`w1:p1` / `tab-1`) MUST NEVER be closed, and the new verified incarnation
    // on `w1:p1` MUST remain completely untouched!
    let closes = sb.log_lines("herdr_closes.log");
    assert!(
        !closes
            .iter()
            .any(|c| c.contains("w1:p1") || c.contains("tab-1")),
        "new incarnation reusing pane w1:p1 MUST NOT be closed: {closes:?}"
    );
    let agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    assert!(
        agents_doc["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| { a["pane_id"] == "w1:p1" && a["agent_session"]["value"] == "sess-lead-2" }),
        "new incarnation sess-lead-2 on w1:p1 must stay live: {agents_doc}"
    );

    // SQLite truth: old parent and old child are ended; spawn_relation ended.
    {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        assert!(
            store
                .get_instance(&old_lead_inst)
                .unwrap()
                .unwrap()
                .ended_at
                .is_some()
        );
        assert!(
            store
                .get_instance(&old_sub_inst)
                .unwrap()
                .unwrap()
                .ended_at
                .is_some()
        );
        assert!(
            store
                .get_active_spawn_relation(&old_sub_inst)
                .unwrap()
                .is_none()
        );
    }

    // New incarnation on `w1:p1` can spawn its own fresh child and stays live!
    let sp_new = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "new-sub",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        sp_new.status.success(),
        "new incarnation spawn failed: {}",
        String::from_utf8_lossy(&sp_new.stderr)
    );
    let new_sub_inst = parse_json_stdout(&sp_new)["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let closes_after_new = sb.log_lines("herdr_closes.log").len();
    thread::sleep(Duration::from_millis(240));
    assert_eq!(sb.log_lines("herdr_closes.log").len(), closes_after_new);
    let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
    assert!(
        store
            .get_instance(&new_sub_inst)
            .unwrap()
            .unwrap()
            .ended_at
            .is_none()
    );
}

#[test]
fn fix06_authoritative_session_disappearance_reclaims_children() {
    let sb = CloseSandbox::new("pm06-sess-");
    fs::write(
        sb.state_dir.join("test_parent_monitor_config.json"),
        json!({"poll_interval_ms": 60}).to_string(),
    )
    .unwrap();

    // 1. Spawn child under `lead` (`herdr/main`) AND an unrelated child under `hc-main` (`hc/app`).
    let sp_h = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "sess-sub",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp_h.status.success());
    let sp_h_doc = parse_json_stdout(&sp_h);
    let sub_h_inst = sp_h_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let lead_inst = {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        store
            .get_active_spawn_relation(&sub_h_inst)
            .unwrap()
            .unwrap()
            .parent_instance_id
    };

    let sp_hc = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "claude",
            "--name",
            "hc-other-sub",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp_hc.status.success());
    let hc_other_inst = parse_json_stdout(&sp_hc)["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Start an active management turn on `sess-sub` and a blocked waiter.
    let mgmt_send = sb.run_manage(
        &["manage", "send", "sess-sub", "--json"],
        Some("active turn before session disappears"),
    );
    assert!(
        mgmt_send.status.success(),
        "manage send failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mgmt_send.stdout),
        String::from_utf8_lossy(&mgmt_send.stderr)
    );
    let task_id = parse_json_stdout(&mgmt_send)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut waiter_cmd = sb.cmd(&["manage", "result", &task_id, "--wait", "10", "--json"]);
    waiter_cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let waiter_start = Instant::now();
    let waiter_handle = thread::spawn(move || waiter_cmd.output().unwrap());
    thread::sleep(Duration::from_millis(150));

    // 2. Authoritatively mark `herdr` session `main` disappeared in `sessions.json`!
    fs::write(
        sb.mock_state.join("sessions.json"),
        json!({"sessions": []}).to_string(),
    )
    .unwrap();

    // 3. Blocked waiter MUST wake promptly with `exited` and SQLite records MUST be reclaimed!
    let waiter_out = waiter_handle.join().unwrap();
    assert!(
        waiter_start.elapsed() < Duration::from_secs(5),
        "authoritative session disappearance did not wake waiter in time"
    );
    let waiter_doc = parse_json_stdout(&waiter_out);
    assert_eq!(waiter_doc["data"]["result_availability"], "exited");

    let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
    assert!(
        store
            .get_instance(&lead_inst)
            .unwrap()
            .unwrap()
            .ended_at
            .is_some()
    );
    assert!(
        store
            .get_instance(&sub_h_inst)
            .unwrap()
            .unwrap()
            .ended_at
            .is_some()
    );
    assert!(
        store
            .get_active_spawn_relation(&sub_h_inst)
            .unwrap()
            .is_none()
    );
    let mt = store.get_managed_turn_by_ask_id(&task_id).unwrap().unwrap();
    assert_eq!(mt.state, patmat_core::evidence::ManagedTurnState::Closed);
    assert_eq!(
        mt.terminal_outcome,
        Some(patmat_core::evidence::ManagedTurnOutcome::Exited)
    );

    // Unrelated `hc` session and its sub-agent MUST remain completely untouched!
    assert_eq!(sb.log_lines("hc_kills.log").len(), 0);
    assert!(
        store
            .get_instance(&hc_other_inst)
            .unwrap()
            .unwrap()
            .ended_at
            .is_none()
    );
}

#[test]
fn fix10_tell_target_closed_notification_obeys_input_protection() {
    // FIX-10.9 #9: `tell` `target_closed` notifications (which have NO `asks` row) MUST flow
    // through `notification_jobs` + input protection: an unsent draft on the live `tell`
    // originator holds the notice `pending` with 0 host prompt calls, and once the draft clears
    // it delivers EXACTLY ONCE and transitions the v6 `notification_jobs` row to `delivered`!
    let sb = CloseSandbox::new("pm10-tell-");
    // Make `lead` (`w1:p1`) busy so `peer` (`w1:p2`)'s `tell` queues in `delivery_queue`.
    sb.set_herdr_status("w1:p1", "working");

    let peer_tell = sb.run_herdr_as(
        "w1:p2",
        &["tell", "lead", "--json"],
        Some("Queued peer tell before lead closes"),
    );
    assert!(
        peer_tell.status.success(),
        "peer tell lead failed: stdout={} stderr={}",
        String::from_utf8_lossy(&peer_tell.stdout),
        String::from_utf8_lossy(&peer_tell.stderr)
    );
    let peer_tell_id = parse_json_stdout(&peer_tell)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Put an unsent human draft on `peer` (`w1:p2`) while `peer` is `idle`!
    sb.set_herdr_status("w1:p2", "idle");
    sb.set_herdr_screen(
        "w1:p2",
        "────────────────────────────────────────\n› half typed draft on peer\n────────────────────────────────────────\n  ? for shortcuts\n",
    );

    // Preview + confirmed force-close `lead` via explicit management CLI.
    let preview = sb.run_manage(&["manage", "close", "lead", "--json"], None);
    assert!(!preview.status.success());
    let snap = parse_json_stdout(&preview)["data"]["confirm_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    let closed = sb.run_manage(
        &[
            "manage",
            "close",
            "lead",
            "--force",
            "--confirm-snapshot",
            &snap,
            "--json",
        ],
        None,
    );
    assert!(
        closed.status.success(),
        "manage close lead failed: stdout={} stderr={}",
        String::from_utf8_lossy(&closed.stdout),
        String::from_utf8_lossy(&closed.stderr)
    );
    let cdata = &parse_json_stdout(&closed)["data"];
    let affected = cdata["affected_tasks"].as_array().unwrap();
    let tell_item = affected
        .iter()
        .find(|t| t["task_id"] == peer_tell_id)
        .unwrap_or_else(|| {
            panic!("missing peer_tell_id {peer_tell_id} in affected_tasks: {affected:?}")
        });
    assert_eq!(tell_item["actual_outcome"], "queue_ended_target_gone");
    assert_eq!(
        tell_item["originator_notified"], "pending",
        "tell target_closed MUST defer as pending when originator has an unsent draft: {tell_item}"
    );

    let count_closed_to_peer = || -> usize {
        sb.herdr_deliveries()
            .into_iter()
            .filter(|d| {
                d["pane"] == "w1:p2"
                    && d["text"]
                        .as_str()
                        .is_some_and(|t| t.contains("[pat&mat closed") && t.contains(&peer_tell_id))
            })
            .count()
    };

    thread::sleep(Duration::from_millis(320));
    assert_eq!(
        count_closed_to_peer(),
        0,
        "unsent draft on tell originator MUST block target_closed delivery (0 host prompts)"
    );

    // Verify SQLite truth: v6 `notification_jobs` has `task_kind='tell', notification_kind='target_closed',
    // state='pending'` with NO `asks` row!
    {
        let ro = Store::open_readonly(&sb.state_dir).unwrap();
        let (task_kind, notif_kind, state): (String, String, String) = ro
            .connection()
            .query_row(
                "SELECT task_kind, notification_kind, state FROM notification_jobs WHERE task_id = ?1",
                [&peer_tell_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(task_kind, "tell");
        assert_eq!(notif_kind, "target_closed");
        assert_eq!(state, "pending");
        let ask_cnt: i64 = ro
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM asks WHERE id = ?1",
                [&peer_tell_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ask_cnt, 0, "tell task must not have an asks row");
    }

    // Clear draft on `peer` -> deferred worker drains and delivers EXACTLY ONCE!
    sb.clear_herdr_screen("w1:p2");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if count_closed_to_peer() >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(
        count_closed_to_peer(),
        1,
        "tell target_closed notification must deliver once draft clears"
    );
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        count_closed_to_peer(),
        1,
        "tell target_closed notification must deliver EXACTLY ONCE"
    );

    let ro = Store::open_readonly(&sb.state_dir).unwrap();
    let final_state: String = ro
        .connection()
        .query_row(
            "SELECT state FROM notification_jobs WHERE task_id = ?1 AND notification_kind = 'target_closed'",
            [&peer_tell_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(final_state, "delivered");
}
