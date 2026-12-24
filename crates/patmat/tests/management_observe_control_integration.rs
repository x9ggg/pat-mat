//! End-to-end integration tests for Phase 3 Issue #37
//! (`[34] 全局读屏、中断与一次性代答`; ADR 0005, ADR 0006, ADR 0007).
//!
//! Covers all #37 acceptance criteria without paid live LLM calls, using the compiled
//! `patmat-rs` daemon + CLI + MCP binaries, isolated temp directories, mock `herdr` & `hc`
//! hosts with exact invocation counters, and full-tree byte-level zero-persistence scans:
//! - AC1: Dual-entry observation (`patmat-manage` Desktop MCP + explicit `patmat manage` CLI)
//!   on the same Main Agent and bound Sub-Agent across `herdr` and `hc`; bounded `--lines` screen
//!   peek returning current turn, host status, waiting_on, block reason, and eligible actions;
//!   turn-scoped `interrupt_agent` preserving session, reporting `unknown` when stop is
//!   unconfirmed (blocking queued next turns), and preventing late interrupts from harming Turn 2.
//! - AC2 & AC3: `answer_dialog` one-shot RAM-only `prompt_id` bound to caller, target instance,
//!   turn, prompt generation, allowed actions, and TTL; strict constrained choices (rejecting
//!   disallowed choices & arbitrary keys/text with zero echo); human-only dialogs (Login,
//!   Directory Trust, Hook, security confirmation, unrecognized) strictly human-handled;
//!   concurrent answer race across Desktop MCP & CLI (at most 1 host key send); second popup with
//!   identical content (`still_blocked` + bumped generation + old prompt_id rejected); prompt
//!   disappeared; expired `prompt_id`; 3-state read-back (`unblocked` / `still_blocked` /
//!   `unknown`); full-tree byte-level zero-persistence scan across SQLite, WAL, SHM, backups,
//!   `daemon.log`, and `PATMAT_MCP_LOG`.
//! - AC4: Parent can observe own sub-agent during a management-initiated turn without
//!   invalidating management's `prompt_id`, while parent `steer`/`stop`/`stop --abandon`/
//!   `answer`/`dismiss --force` are forbidden; parent retains full control of its own turns;
//!   ordinary peers, `LegacyBasic` pairings, canceled local confirmation on sensitive ops,
//!   legacy daemons without `management.observe_control.v1`, and `dsh` targets cannot escalate.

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
use patmat_proto::{
    ClientKind, DAEMON_CAPABILITIES, HelloParams, HelloResult, MAX_FRAME_BYTES, PROTO_VERSION,
    RpcError, RpcRequest, RpcResponse, capability, parse_request, read_frame, rpc_code,
    write_frame,
};
use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Shared Dual-Host Management Observe/Control Sandbox
// ---------------------------------------------------------------------------

struct ManageControlSandbox {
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

impl ManageControlSandbox {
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

case "${1:-}" in
  --version)
    printf 'herdr 0.9.5-mock\n'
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
        if [ -f "$state/get_unavailable_once_${target}" ]; then
          rm -f "$state/get_unavailable_once_${target}"
          printf '{"error":{"code":"unavailable","message":"transient host unreachable"}}\n' >&2
          exit 1
        fi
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
        st=$(jq -r --arg p "$pane" '[.result.agents[] | select(.pane_id == $p)][0].agent_status // "idle"' "$state/agents.json")
        if [ "$st" = "blocked" ]; then
          rmdir "$alock"
          printf '{"error":{"code":"agent_blocked","message":"blocked"}}\n' >&2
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
      send-keys)
        target=$1; shift
        keys_joined="$*"
        if [ "$keys_joined" = "ctrl+c" ]; then
          printf '%s %s\n' "$target" "$keys_joined" >>"$state/herdr_interrupts.log"
          if [ -f "$state/interrupt_fail_${target}" ]; then
            printf '{"error":{"code":"io_error","message":"interrupt transport error"}}\n' >&2
            exit 1
          fi
          if [ ! -f "$state/interrupt_stay_working_${target}" ]; then
            alock="$state/agents.lock"
            while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
            tmp=$(mktemp)
            jq --arg p "$target" \
              '.result.agents |= map(if .pane_id == $p then .agent_status = "idle" | .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' \
              "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
            rmdir "$alock"
          fi
          printf '{"result":{"ok":true}}\n'
          exit 0
        fi
        printf '%s %s\n' "$target" "$keys_joined" >>"$state/herdr_dialog_keys.log"
        if [ -f "$state/send_keys_delay_ms_${target}" ]; then
          sleep 0.15
        fi
        mode=$(cat "$state/send_keys_mode_${target}" 2>/dev/null || echo ok)
        if [ -f "$state/send_keys_mode_${target}" ]; then
          rm -f "$state/send_keys_mode_${target}"
        fi
        case "$mode" in
          malformed)
            printf 'truncated-non-json\n'
            exit 0
            ;;
          reject_canary)
            printf '{"error":{"code":"pane_closed","message":"pane closed HOST_ERR_SCREEN_CANARY_LEAK_37"}}\n' >&2
            exit 1
            ;;
        esac
        if [ -f "$state/read_fail_after_keys_${target}" ]; then
          : >"$state/read_fail_${target}"
          rm -f "$state/read_fail_after_keys_${target}"
        fi
        if [ -f "$state/screen_after_keys_${target}" ]; then
          cp "$state/screen_after_keys_${target}" "$state/screen_${target}"
          rm -f "$state/screen_after_keys_${target}"
        fi
        if [ -f "$state/status_after_keys_${target}" ]; then
          st=$(cat "$state/status_after_keys_${target}")
          alock="$state/agents.lock"
          while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
          tmp=$(mktemp)
          jq --arg p "$target" --arg st "$st" \
            '.result.agents |= map(if .pane_id == $p then .agent_status = $st | .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' \
            "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
          rmdir "$alock"
          rm -f "$state/status_after_keys_${target}"
        fi
        printf '{"result":{"ok":true}}\n'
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
        printf '%s\n' "$pane" >>"$state/herdr_closes.log"
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(select(.pane_id != $p))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
        printf '{"result":{"ok":true}}\n'
        ;;
      send-text)
        if [ "${1:-}" = "--" ]; then shift; fi
        pane=$1; text=$2
        jq -cn --arg p "$pane" --arg t "$text" '{pane: $p, text: $t}' >>"$state/herdr_dialog_text.jsonl"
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
        printf '{"result":{"tab":{"tab_id":"%s"},"root_pane":{"pane_id":"%s"}}}\n' "$tab_id" "$pane_id"
        ;;
      get)
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1}}}\n' "$1"
        ;;
      close)
        tab=$1
        printf '%s\n' "$tab" >>"$state/herdr_closes.log"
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

case "${1:-}" in
  --version)
    printf 'hc 0.1.23-mock\n'
    ;;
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
      printf '› \n'
    fi
    ;;
  interrupt)
    addr=$2; shift 2
    printf '%s\n' "$addr" >>"$state/hc_interrupts.log"
    if [ -f "$state/hc_interrupt_stay_working_${addr}" ]; then
      printf '{"key":"ctrl+c","outcome":"still_working"}\n'
      exit 0
    fi
    alock="$state/terminals.lock"
    while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
    tmp=$(mktemp)
    jq --arg a "$addr" \
      '.result.terminals |= map(if .address == $a then .status.state = "idle" | .turn = ((.turn // 0) + 1) else . end)' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    rmdir "$alock"
    printf '{"key":"ctrl+c","outcome":"stopped"}\n'
    ;;
  keys)
    addr=$2; shift 2
    keys_args=()
    while [ $# -gt 0 ]; do
      if [ "$1" = "--json" ]; then
        shift
        continue
      fi
      keys_args+=("$1")
      shift
    done
    printf '%s %s\n' "$addr" "${keys_args[*]}" >>"$state/hc_dialog_keys.log"
    hc_mode=$(cat "$state/hc_keys_mode_${addr}" 2>/dev/null || echo ok)
    if [ -f "$state/hc_keys_mode_${addr}" ]; then
      rm -f "$state/hc_keys_mode_${addr}"
    fi
    case "$hc_mode" in
      reject_canary)
        printf '{"error":{"kind":"finished","message":"terminal exited HOST_ERR_SCREEN_CANARY_LEAK_37"}}\n' >&2
        exit 11
        ;;
    esac
    if [ -f "$state/hc_read_fail_after_keys_${addr}" ]; then
      : >"$state/hc_read_fail_${addr}"
      rm -f "$state/hc_read_fail_after_keys_${addr}"
    fi
    if [ -f "$state/hc_screen_after_keys_${addr}" ]; then
      cp "$state/hc_screen_after_keys_${addr}" "$state/hc_screen_${addr}"
      rm -f "$state/hc_screen_after_keys_${addr}"
    fi
    if [ -f "$state/hc_status_after_keys_${addr}" ]; then
      st=$(cat "$state/hc_status_after_keys_${addr}")
      alock="$state/terminals.lock"
      while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
      tmp=$(mktemp)
      jq --arg a "$addr" --arg st "$st" \
        '.result.terminals |= map(if .address == $a then .status.state = $st | .turn = ((.turn // 0) + 1) else . end)' \
        "$state/terminals.json" >"$tmp"
      mv "$tmp" "$state/terminals.json"
      rmdir "$alock"
      rm -f "$state/hc_status_after_keys_${addr}"
    fi
    printf '{"ok":true}\n'
    ;;
  send)
    shift
    force_send=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --force) force_send=1; shift ;;
        --json) shift ;;
        --) shift; break ;;
        *) break ;;
      esac
    done
    addr=$1; text=$2
    if [ "$force_send" -eq 1 ]; then
      jq -cn --arg a "$addr" --arg t "$text" '{addr:$a, text:$t}' >>"$state/hc_dialog_text.jsonl"
      if [ -f "$state/hc_screen_after_keys_${addr}" ]; then
        cp "$state/hc_screen_after_keys_${addr}" "$state/hc_screen_${addr}"
        rm -f "$state/hc_screen_after_keys_${addr}"
      fi
      if [ -f "$state/hc_status_after_keys_${addr}" ]; then
        st=$(cat "$state/hc_status_after_keys_${addr}")
        alock="$state/terminals.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg a "$addr" --arg st "$st" \
          '.result.terminals |= map(if .address == $a then .status.state = $st | .turn = ((.turn // 0) + 1) else . end)' \
          "$state/terminals.json" >"$tmp"
        mv "$tmp" "$state/terminals.json"
        rmdir "$alock"
        rm -f "$state/hc_status_after_keys_${addr}"
      fi
      printf '{"ok":true,"started":true}\n'
      exit 0
    fi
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

    fn set_herdr_status(&self, pane: &str, status: &str) {
        let p = self.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == pane {
                a["agent_status"] = Value::String(status.to_string());
                let next = a["state_change_seq"].as_i64().unwrap_or(0) + 1;
                a["state_change_seq"] = json!(next);
            }
        }
        fs::write(&p, doc.to_string()).unwrap();
    }

    fn set_herdr_screen(&self, pane: &str, screen: &str) {
        fs::write(self.mock_state.join(format!("screen_{pane}")), screen).unwrap();
    }

    fn set_hc_status(&self, addr: &str, status: &str) {
        let p = self.mock_state.join("terminals.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        for t in doc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"] == addr {
                t["status"]["state"] = Value::String(status.to_string());
                let next = t["turn"].as_i64().unwrap_or(0) + 1;
                t["turn"] = json!(next);
            }
        }
        fs::write(&p, doc.to_string()).unwrap();
    }

    fn set_hc_screen(&self, addr: &str, screen: &str) {
        fs::write(self.mock_state.join(format!("hc_screen_{addr}")), screen).unwrap();
    }

    fn add_herdr_dsh_agent(&self, pane: &str, name: &str) {
        let p = self.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        doc["result"]["agents"].as_array_mut().unwrap().push(json!({
            "pane_id": pane,
            "name": name,
            "agent": "dsh",
            "agent_status": "working",
            "cwd": "/tmp/proj-dsh",
            "tab_id": "tab-dsh",
            "terminal_id": format!("term_{pane}"),
            "state_change_seq": 1,
            "agent_session": {
                "agent": "dsh",
                "source": "herdr:dsh",
                "kind": "id",
                "value": "dsh-sess-1"
            },
            "tokens": {"name": name, "short": "Dsh", "role": "acp"}
        }));
        fs::write(&p, doc.to_string()).unwrap();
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

    fn log_count_for(&self, filename: &str, target: &str) -> usize {
        self.log_lines(filename)
            .into_iter()
            .filter(|l| l == target || l.starts_with(&format!("{target} ")))
            .count()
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

        // Pair claude-desktop with full scope; deepseek-desktop starts at legacy_basic.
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

impl Drop for ManageControlSandbox {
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

const APPROVAL_MENU_SCREEN: &str = "\
Working on task...
Do you want to proceed?
  ❯ 1. Yes
    2. Yes, and don't ask again for this directory
    3. No, and tell Claude what to do differently (esc)
";

const YN_PROMPT_SCREEN: &str = "\
Running migration tool
Allow command `cargo test`? [y/n]
";

const LOGIN_SCREEN: &str = "\
Authentication required
Please log in to continue
Open https://example.com/oauth/authorize and enter code ABCD-1234
";

const DIRECTORY_TRUST_SCREEN: &str = "\
Do you trust the files in this folder?
/Users/dev/secret-repo
  ❯ 1. Yes, proceed
    2. No, exit
";

const HOOK_SCREEN: &str = "\
PreToolUse hook requires approval before executing shell hook script
Allow hook `.claude/hooks/pre_tool.sh` to run?
  ❯ 1. Yes
    2. No
";

// ---------------------------------------------------------------------------
// AC1: Dual-entry observation, bounded peek, turn-scoped interrupt, unknown,
//      late interrupt protection, session preserved (herdr + hc, Main + Sub)
// ---------------------------------------------------------------------------

#[test]
fn ac1_dual_entry_peek_and_turn_scoped_interrupt_herdr_and_hc() {
    let sb = ManageControlSandbox::new("pm37-ac1-");
    sb.setup_desktop_clients();

    // 1. Spawn a bound sub-agent on `herdr` (parent = `lead`) and one on `hc` (parent = `hc-main`).
    let sp_herdr = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "worker-h",
            "--prompt",
            "audit auth",
            "--json",
        ],
        None,
    );
    assert!(
        sp_herdr.status.success(),
        "herdr spawn failed: {}",
        String::from_utf8_lossy(&sp_herdr.stderr)
    );
    let worker_h_pane = parse_json_stdout(&sp_herdr)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Also spawn a sibling sub-agent on `herdr` to verify targeted interrupt never touches siblings.
    let sp_sib = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "sibling-h",
            "--prompt",
            "keep running",
            "--json",
        ],
        None,
    );
    assert!(sp_sib.status.success());
    let sibling_h_pane = parse_json_stdout(&sp_sib)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    let sp_hc = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "claude",
            "--name",
            "worker-hc",
            "--prompt",
            "check hc logs",
            "--json",
        ],
        None,
    );
    assert!(
        sp_hc.status.success(),
        "hc spawn failed: {}",
        String::from_utf8_lossy(&sp_hc.stderr)
    );
    let worker_hc_addr = parse_json_stdout(&sp_hc)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Verify Full Desktop MCP advertises all 13 implemented management tools and rejects
    //    unknown tools with -32602.
    let mut claude_mcp = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude_mcp.initialize();
    let tools: Vec<String> = claude_mcp.tools_list(2)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        tools,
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
    let resp = claude_mcp.call_tool(3, "nonexistent_tool", json!({}));
    assert_eq!(
        resp["error"]["code"], -32602,
        "unknown tool must return -32602"
    );

    // 3. Populate a 45-line screen ending with an approval dialog on `worker-h` (`blocked`),
    //    and a 30-line screen on `hc-main` (`working`).
    let mut long_screen = String::new();
    for idx in 1..=40 {
        long_screen.push_str(&format!("step {idx}: analyzing module_{idx}.rs\n"));
    }
    long_screen.push_str(APPROVAL_MENU_SCREEN);
    sb.set_herdr_screen(&worker_h_pane, &long_screen);
    sb.set_herdr_status(&worker_h_pane, "blocked");

    let mut hc_screen = String::new();
    for idx in 1..=28 {
        hc_screen.push_str(&format!("hc log line {idx}\n"));
    }
    hc_screen.push_str("Working on hc main task…\n");
    sb.set_hc_screen("t1", &hc_screen);
    sb.set_hc_status("t1", "working");

    // 4. Dual-entry observation on the SAME target (`worker-h`): Desktop MCP + explicit CLI.
    let mcp_peek_h = claude_mcp.call_tool(10, "peek_agent", json!({"to": "worker-h", "lines": 12}));
    assert_ne!(
        mcp_peek_h["result"]["isError"], true,
        "mcp peek: {mcp_peek_h}"
    );
    let d_mcp = &mcp_peek_h["result"]["structuredContent"]["data"];
    assert_eq!(d_mcp["agent_role"], "sub_agent");
    assert_eq!(d_mcp["turn"], 1);
    assert_eq!(d_mcp["host_status"], "blocked");
    assert_eq!(d_mcp["waiting_on"], "parent");
    assert!(d_mcp["lines"].as_array().unwrap().len() <= 12);
    assert_eq!(d_mcp["truncated"], true);
    assert_eq!(d_mcp["blocking"]["management_answerable"], true);
    assert!(
        d_mcp["blocking"]["prompt_id"]
            .as_str()
            .unwrap()
            .starts_with("prm_")
    );
    assert_eq!(
        d_mcp["blocking"]["allowed_actions"],
        json!(["1", "2", "3", "cancel"])
    );

    let cli_peek_h_out = sb.run_manage(
        &["manage", "peek", "worker-h", "--lines", "12", "--json"],
        None,
    );
    assert!(
        cli_peek_h_out.status.success(),
        "cli peek failed: {}",
        String::from_utf8_lossy(&cli_peek_h_out.stderr)
    );
    let d_cli = &parse_json_stdout(&cli_peek_h_out)["data"];
    assert_eq!(d_cli["instance_id"], d_mcp["instance_id"]);
    assert_eq!(d_cli["turn"], 1);
    assert_eq!(d_cli["host_status"], "blocked");
    assert_eq!(d_cli["blocking"]["management_answerable"], true);
    // Distinct caller-bound prompt_ids on the same prompt!
    assert_ne!(
        d_cli["blocking"]["prompt_id"],
        d_mcp["blocking"]["prompt_id"]
    );

    // Also verify dual-entry observation on `hc` Main Agent (`hc-main`) and `hc` Sub-Agent (`worker-hc`).
    let mcp_peek_hc = claude_mcp.call_tool(11, "peek_agent", json!({"to": "hc-main", "lines": 10}));
    assert_ne!(mcp_peek_hc["result"]["isError"], true);
    assert_eq!(
        mcp_peek_hc["result"]["structuredContent"]["data"]["agent_role"],
        "main"
    );
    assert_eq!(
        mcp_peek_hc["result"]["structuredContent"]["data"]["host"],
        "hc"
    );
    assert!(
        mcp_peek_hc["result"]["structuredContent"]["data"]["lines"]
            .as_array()
            .unwrap()
            .len()
            <= 10
    );
    let cli_peek_hc_sub = sb.run_manage(&["manage", "peek", "worker-hc", "--poll", "--json"], None);
    assert!(cli_peek_hc_sub.status.success());
    assert_eq!(
        parse_json_stdout(&cli_peek_hc_sub)["data"]["agent_role"],
        "sub_agent"
    );

    // 5. Turn-scoped `interrupt_agent` on `worker-h` (Turn 1):
    //    First test UNCONFIRMED stop (`stay_working` -> `unknown` + blocks queued next task).
    sb.set_herdr_status(&worker_h_pane, "working");
    fs::write(
        sb.mock_state
            .join(format!("interrupt_stay_working_{worker_h_pane}")),
        "1",
    )
    .unwrap();

    let int_unk = claude_mcp.call_tool(
        20,
        "interrupt_agent",
        json!({"to": "worker-h", "turn": 1, "timeout_seconds": 1}),
    );
    assert_eq!(int_unk["result"]["isError"], true);
    let unk_sc = &int_unk["result"]["structuredContent"];
    assert_eq!(unk_sc["error"]["code"], "operation_unknown");
    assert_eq!(unk_sc["data"]["stop_status"], "unknown");
    assert_eq!(unk_sc["data"]["turn_state"], "stopping");
    assert_eq!(unk_sc["data"]["session_preserved"], true);
    assert_eq!(sb.log_count_for("herdr_interrupts.log", &worker_h_pane), 1);
    assert_eq!(sb.log_count_for("herdr_interrupts.log", &sibling_h_pane), 0);

    // Queue a next task while Turn 1 is `stopping`: MUST stay queued and NOT dispatch early!
    let deliveries_before_q = sb.log_lines("herdr_deliveries.jsonl").len();
    let queued_send = claude_mcp.call_tool(
        21,
        "send_message",
        json!({"to": "worker-h", "body": "turn 2 queued while stopping"}),
    );
    assert_ne!(queued_send["result"]["isError"], true);
    let queued_ask_id = queued_send["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        queued_send["result"]["structuredContent"]["data"]["delivery"],
        "queued"
    );
    assert_eq!(
        sb.log_lines("herdr_deliveries.jsonl").len(),
        deliveries_before_q
    );

    // Attempting to interrupt the queued-not-started ask MUST fail with `operation_conflict` and 0 interrupts!
    let int_queued = sb.run_manage(
        &[
            "manage",
            "interrupt",
            "worker-h",
            "--ask",
            &queued_ask_id,
            "--json",
        ],
        None,
    );
    assert_ne!(int_queued.status.code(), Some(0));
    assert_eq!(
        parse_json_stdout(&int_queued)["error"]["code"],
        "operation_conflict"
    );
    assert_eq!(sb.log_count_for("herdr_interrupts.log", &worker_h_pane), 1);

    // Now target transitions to `idle`; retrying `interrupt_agent` confirms Turn 1 cleanly
    // WITHOUT sending a duplicate ctrl+c (interrupt count stays 1)!
    let _ = fs::remove_file(
        sb.mock_state
            .join(format!("interrupt_stay_working_{worker_h_pane}")),
    );
    sb.set_herdr_status(&worker_h_pane, "idle");
    let int_confirm = claude_mcp.call_tool(
        22,
        "interrupt_agent",
        json!({"to": "worker-h", "turn": 1, "timeout_seconds": 2}),
    );
    assert_ne!(
        int_confirm["result"]["isError"], true,
        "confirm: {int_confirm}"
    );
    assert_eq!(
        int_confirm["result"]["structuredContent"]["data"]["stop_status"],
        "interrupted"
    );
    assert_eq!(
        int_confirm["result"]["structuredContent"]["data"]["session_preserved"],
        true
    );
    assert_eq!(
        sb.log_count_for("herdr_interrupts.log", &worker_h_pane),
        1,
        "retrying stop after target is already idle must NOT send a duplicate ctrl+c"
    );

    // Trigger Turn 2 on `worker-h` (explicitly via parent or management send after idle)
    // and verify a LATE interrupt targeting Turn 1 NEVER harms Turn 2!
    let t2_send = claude_mcp.call_tool(
        23,
        "send_message",
        json!({"to": "worker-h", "body": "turn 2 active work"}),
    );
    assert_ne!(t2_send["result"]["isError"], true);
    // Ensure Turn 2 is active and working
    sb.set_herdr_status(&worker_h_pane, "working");
    let interrupts_before_late = sb.log_count_for("herdr_interrupts.log", &worker_h_pane);
    let late_int = sb.run_manage(
        &["manage", "interrupt", "worker-h", "--turn", "1", "--json"],
        None,
    );
    assert_ne!(late_int.status.code(), Some(0));
    let late_json = parse_json_stdout(&late_int);
    assert_eq!(late_json["data"]["stop_status"], "already_closed");
    assert_eq!(late_json["error"]["code"], "operation_conflict");
    assert_eq!(
        sb.log_count_for("herdr_interrupts.log", &worker_h_pane),
        interrupts_before_late,
        "late interrupt for Turn 1 must send ZERO host interrupts"
    );
    // Verify Turn 2 is still working and untouched!
    let peek_t2 = claude_mcp.call_tool(24, "peek_agent", json!({"to": "worker-h"}));
    assert_eq!(
        peek_t2["result"]["structuredContent"]["data"]["host_status"],
        "working"
    );

    // 6. Verify `--abandon` validation and clean abandon on `hc` sub-agent (`worker-hc`).
    let bad_abandon = sb.run_manage(
        &["manage", "interrupt", "worker-hc", "--abandon", "--json"],
        None,
    );
    assert_eq!(bad_abandon.status.code(), Some(2));
    assert_eq!(
        parse_json_stdout(&bad_abandon)["error"]["code"],
        "invalid_argument"
    );

    fs::write(
        sb.mock_state
            .join(format!("hc_interrupt_stay_working_{worker_hc_addr}")),
        "1",
    )
    .unwrap();
    let hc_unk = sb.run_manage(
        &[
            "manage",
            "interrupt",
            "worker-hc",
            "--turn",
            "1",
            "--timeout",
            "1",
            "--json",
        ],
        None,
    );
    assert_eq!(hc_unk.status.code(), Some(7));
    assert_eq!(parse_json_stdout(&hc_unk)["data"]["stop_status"], "unknown");
    assert_eq!(sb.log_count_for("hc_interrupts.log", &worker_hc_addr), 1);

    let hc_abandon = sb.run_manage(
        &[
            "manage",
            "interrupt",
            "worker-hc",
            "--turn",
            "1",
            "--abandon",
            "--json",
        ],
        None,
    );
    assert!(
        hc_abandon.status.success(),
        "abandon failed: {}",
        String::from_utf8_lossy(&hc_abandon.stderr)
    );
    assert_eq!(
        parse_json_stdout(&hc_abandon)["data"]["stop_status"],
        "abandoned"
    );
    assert_eq!(sb.log_count_for("hc_interrupts.log", &worker_hc_addr), 1);

    // 7. Verify turn-scoped Main Agent `interrupt_agent` on `peer` (`herdr`) and `hc-main` (`hc`),
    //    including session preservation AND late-ask-id non-interference on Main Agent!
    let peer_t1 = claude_mcp.call_tool(
        30,
        "send_message",
        json!({"to": "peer", "body": "main task 1"}),
    );
    assert_ne!(peer_t1["result"]["isError"], true);
    let peer_ask1 = peer_t1["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let int_peer1 = claude_mcp.call_tool(
        31,
        "interrupt_agent",
        json!({"to": "peer", "ask_id": peer_ask1, "timeout_seconds": 2}),
    );
    assert_ne!(
        int_peer1["result"]["isError"], true,
        "int peer1: {int_peer1}"
    );
    assert_eq!(
        int_peer1["result"]["structuredContent"]["data"]["stop_status"],
        "interrupted"
    );
    assert_eq!(
        int_peer1["result"]["structuredContent"]["data"]["session_preserved"],
        true
    );
    assert_eq!(sb.log_count_for("herdr_interrupts.log", "w1:p2"), 1);

    // Start Main Agent Turn 2 on `peer` -> late interrupt for `peer_ask1` MUST NOT harm Turn 2!
    let peer_t2 = claude_mcp.call_tool(
        32,
        "send_message",
        json!({"to": "peer", "body": "main task 2"}),
    );
    assert_ne!(peer_t2["result"]["isError"], true);
    let late_peer = claude_mcp.call_tool(
        33,
        "interrupt_agent",
        json!({"to": "peer", "ask_id": peer_ask1}),
    );
    assert_eq!(late_peer["result"]["isError"], true);
    assert_eq!(
        late_peer["result"]["structuredContent"]["data"]["stop_status"],
        "already_closed"
    );
    assert_eq!(
        sb.log_count_for("herdr_interrupts.log", "w1:p2"),
        1,
        "late main-agent interrupt must send ZERO extra interrupts"
    );
    assert_eq!(sb.log_count_for("herdr_interrupts.log", "w1:p1"), 0);
    assert_eq!(sb.log_count_for("herdr_interrupts.log", &sibling_h_pane), 0);

    // Main Agent interrupt on `hc` (`hc-main`)
    let int_hc_main = sb.run_manage(
        &["manage", "interrupt", "hc-main", "--timeout", "2", "--json"],
        None,
    );
    assert!(int_hc_main.status.success());
    assert_eq!(
        parse_json_stdout(&int_hc_main)["data"]["stop_status"],
        "interrupted"
    );
    assert_eq!(
        parse_json_stdout(&int_hc_main)["data"]["session_preserved"],
        true
    );
    assert_eq!(sb.log_count_for("hc_interrupts.log", "t1"), 1);

    // Confirm `peer`, `worker-h`, `hc-main` sessions are ALL preserved in `list_agents`.
    let listed = claude_mcp.call_tool(34, "list_agents", json!({}));
    let list_str = listed.to_string();
    assert!(
        list_str.contains("peer") && list_str.contains("worker-h") && list_str.contains("hc-main")
    );

    claude_mcp.close();
}

// ---------------------------------------------------------------------------
// AC2 + AC3: One-shot prompt_id, constrained options, human-only dialogs,
//            concurrent race, second identical popup, disappeared, expired,
//            3-state readback, and full-tree zero-persistence canary scan
// ---------------------------------------------------------------------------

#[test]
fn ac2_ac3_answer_dialog_one_shot_race_identical_popup_states_and_zero_persistence() {
    let sb = ManageControlSandbox::new("pm37-ac23-");
    sb.setup_desktop_clients();

    let canary_screen_peek = "SCREEN_PEEK_CANARY_ALPHA_3791";
    let canary_dialog_body = "DIALOG_BODY_CANARY_BETA_3792";
    let canary_hook_body = "HOOK_SECRET_CANARY_GAMMA_3793";
    let canary_choice_mcp = "ARB_CHOICE_CANARY_MCP_3794";
    let canary_keys_mcp = "RAW_KEYS_CANARY_MCP_3795";
    let canary_choice_cli = "ARB_CHOICE_CANARY_CLI_3796";
    let canary_keys_cli = "RAW_KEYS_CANARY_CLI_3797";
    let canary_unknown_flag = "UNKNOWN_FLAG_VAL_CANARY_3798";
    let canary_host_err = "HOST_ERR_SCREEN_CANARY_LEAK_37";

    let mut claude_mcp = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude_mcp.initialize();

    // Pin daemon clock for deterministic TTL expiry tests.
    let t0: i64 = 1_800_000_000_000;
    fs::write(sb.state_dir.join("test_clock_ms.txt"), t0.to_string()).unwrap();

    // 1. Human-only dialogs (Login, Directory Trust, Hook) MUST NEVER issue a prompt_id!
    for (label, screen) in [
        ("login", LOGIN_SCREEN.to_string()),
        ("directory_trust", DIRECTORY_TRUST_SCREEN.to_string()),
        (
            "hook",
            format!("{HOOK_SCREEN}\nsecret={canary_hook_body}\n"),
        ),
    ] {
        sb.set_herdr_status("w1:p2", "blocked");
        sb.set_herdr_screen("w1:p2", &screen);
        let pk = claude_mcp.call_tool(10, "peek_agent", json!({"to": "peer"}));
        assert_ne!(pk["result"]["isError"], true, "{label} peek failed: {pk}");
        let d = &pk["result"]["structuredContent"]["data"];
        assert_eq!(
            d["blocking"]["requires_human"], true,
            "{label} must require human"
        );
        assert_eq!(
            d["blocking"]["management_answerable"], false,
            "{label} must not be management_answerable"
        );
        assert!(
            d["blocking"]["prompt_id"].is_null(),
            "{label} must NEVER issue a prompt_id"
        );
        assert!(
            !d["blocking"]["reason"].as_str().unwrap_or("").is_empty(),
            "{label} must report a block reason"
        );
        assert!(d["blocking"]["human_handoff"]["inspect_command"].is_string());
    }

    // 2. Recognized prompt with screen canary + strict choice & arbitrary input rejections.
    let dialog_screen_1 =
        format!("Context {canary_screen_peek}\n{canary_dialog_body}\n{APPROVAL_MENU_SCREEN}");
    sb.set_herdr_status("w1:p2", "blocked");
    sb.set_herdr_screen("w1:p2", &dialog_screen_1);

    let pk_mcp_1 = claude_mcp.call_tool(20, "peek_agent", json!({"to": "peer"}));
    let p_mcp_1 = pk_mcp_1["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let gen_1 = pk_mcp_1["result"]["structuredContent"]["data"]["blocking"]["prompt_generation"]
        .as_u64()
        .unwrap();

    // Disallowed option ("9"), arbitrary choice, extra raw `keys`/`text` on MCP: ZERO keys, ZERO echo!
    let bad_opt = claude_mcp.call_tool(
        21,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_mcp_1, "choice": "9"}),
    );
    assert_eq!(bad_opt["result"]["isError"], true);
    assert_eq!(
        bad_opt["result"]["structuredContent"]["error"]["code"],
        "invalid_argument"
    );

    let bad_arb = claude_mcp.call_tool(
        22,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_mcp_1, "choice": canary_choice_mcp}),
    );
    assert_eq!(bad_arb["result"]["isError"], true);
    assert!(!bad_arb.to_string().contains(canary_choice_mcp));

    let bad_keys = claude_mcp.call_tool(
        23,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_mcp_1, "choice": "1", "keys": canary_keys_mcp}),
    );
    assert_eq!(bad_keys["result"]["isError"], true);
    assert!(!bad_keys.to_string().contains(canary_keys_mcp));

    // CLI arbitrary choice / `--keys` / unknown `--foo=CANARY`: ZERO keys, ZERO echo!
    let bogus_flag = format!("--bogus={canary_unknown_flag}");
    for bad_cli_args in [
        vec![
            "manage",
            "answer",
            "peer",
            "--prompt-id",
            &p_mcp_1,
            "--choice",
            canary_choice_cli,
            "--json",
        ],
        vec![
            "manage",
            "answer",
            "peer",
            "--prompt-id",
            &p_mcp_1,
            "--choice",
            "1",
            "--keys",
            canary_keys_cli,
            "--json",
        ],
        vec![
            "manage",
            "answer",
            "peer",
            "--prompt-id",
            &p_mcp_1,
            "--choice",
            "1",
            &bogus_flag,
            "--json",
        ],
    ] {
        let out = sb.run_manage(&bad_cli_args, None);
        assert_eq!(out.status.code(), Some(2));
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!combined.contains(canary_choice_cli));
        assert!(!combined.contains(canary_keys_cli));
        assert!(!combined.contains(canary_unknown_flag));
    }
    assert_eq!(sb.log_count_for("herdr_dialog_keys.log", "w1:p2"), 0);

    // 3. Cross-caller theft attempt + Concurrent answer race between Desktop MCP and Explicit CLI!
    let pk_cli_1 = sb.run_manage(&["manage", "peek", "peer", "--json"], None);
    assert!(pk_cli_1.status.success());
    let p_cli_1 = parse_json_stdout(&pk_cli_1)["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(p_cli_1, p_mcp_1);

    // CLI tries Desktop's `prompt_id` -> `not_authorized`, 0 keys, does NOT consume `p_mcp_1`!
    let theft_cli = sb.run_manage(
        &[
            "manage",
            "answer",
            "peer",
            "--prompt-id",
            &p_mcp_1,
            "--choice",
            "1",
            "--json",
        ],
        None,
    );
    assert_ne!(theft_cli.status.code(), Some(0));
    assert_eq!(
        parse_json_stdout(&theft_cli)["error"]["code"],
        "not_authorized"
    );

    // Desktop tries CLI's `prompt_id` -> `not_authorized`, 0 keys, does NOT consume `p_cli_1`!
    let theft_mcp = claude_mcp.call_tool(
        24,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_cli_1, "choice": "1"}),
    );
    assert_eq!(theft_mcp["result"]["isError"], true);
    assert_eq!(
        theft_mcp["result"]["structuredContent"]["error"]["code"],
        "not_authorized"
    );
    assert_eq!(sb.log_count_for("herdr_dialog_keys.log", "w1:p2"), 0);

    // Concurrent race: Desktop answers `p_mcp_1` and CLI answers `p_cli_1` simultaneously!
    // Host transitions to IDENTICAL popup #2 (`still_blocked`) after the winning key send so we
    // test BOTH the concurrent race AND consecutive identical popups cleanly!
    fs::write(sb.mock_state.join("send_keys_delay_ms_w1:p2"), "1").unwrap();
    fs::write(
        sb.mock_state.join("screen_after_keys_w1:p2"),
        &dialog_screen_1,
    )
    .unwrap();
    fs::write(sb.mock_state.join("status_after_keys_w1:p2"), "blocked").unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let b_cli = Arc::clone(&barrier);
    let bin = sb.patmat_bin();
    let path_env = sb.path_env();
    let home_dir = sb.home_dir.clone();
    let mock_state = sb.mock_state.clone();
    let state_dir = sb.state_dir.clone();
    let config_dir = sb.config_dir.clone();
    let socket_path = sb.socket_path.clone();
    let p_cli_clone = p_cli_1.clone();

    let cli_thread = thread::spawn(move || {
        b_cli.wait();
        let mut c = Command::new(bin);
        c.args([
            "manage",
            "answer",
            "peer",
            "--prompt-id",
            &p_cli_clone,
            "--choice",
            "1",
            "--json",
        ]);
        c.env_clear();
        c.env("PATH", path_env);
        c.env("HOME", home_dir);
        c.env("MOCK_STATE", mock_state);
        c.env("PATMAT_TEST_MODE", "1");
        c.env("PATMAT_STATE_DIR", state_dir);
        c.env("PATMAT_CONFIG_DIR", config_dir);
        c.env("PATMAT_SOCKET", socket_path);
        run_cmd_with_stdin(c, None)
    });

    barrier.wait();
    let mcp_race_resp = claude_mcp.call_tool(
        25,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_mcp_1, "choice": "1"}),
    );
    let cli_race_out = cli_thread.join().unwrap();
    let cli_race_json = parse_json_stdout(&cli_race_out);
    let _ = fs::remove_file(sb.mock_state.join("send_keys_delay_ms_w1:p2"));

    let mcp_won = mcp_race_resp["result"]["isError"] != true;
    let cli_won = cli_race_out.status.success();
    assert_ne!(
        mcp_won, cli_won,
        "concurrent race MUST have exactly one winner! mcp={mcp_race_resp} cli={cli_race_json}"
    );
    assert_eq!(
        sb.log_count_for("herdr_dialog_keys.log", "w1:p2"),
        1,
        "concurrent race MUST deliver keys to host EXACTLY ONCE"
    );

    // 4. Verify second popup with IDENTICAL content: winner got `still_blocked` + bumped generation
    //    + fresh prompt_id; loser got `operation_conflict`; replaying `p_mcp_1` fails with 0 keys!
    let (winner_data, loser_code) = if mcp_won {
        (
            &mcp_race_resp["result"]["structuredContent"]["data"],
            cli_race_json["error"]["code"].as_str().unwrap_or(""),
        )
    } else {
        (
            &cli_race_json["data"],
            mcp_race_resp["result"]["structuredContent"]["error"]["code"]
                .as_str()
                .unwrap_or(""),
        )
    };
    assert_eq!(loser_code, "operation_conflict");
    assert_eq!(winner_data["status"], "still_blocked");
    let gen_2 = winner_data["blocking"]["prompt_generation"]
        .as_u64()
        .unwrap();
    assert!(
        gen_2 > gen_1,
        "identical second popup must bump prompt_generation"
    );
    let p_gen2 = winner_data["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(p_gen2, p_mcp_1);
    assert_ne!(p_gen2, p_cli_1);

    // Replaying consumed/superseded `p_mcp_1` MUST fail with `operation_conflict` and 0 extra keys!
    let replay_old = claude_mcp.call_tool(
        26,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_mcp_1, "choice": "1"}),
    );
    assert_eq!(replay_old["result"]["isError"], true);
    assert_eq!(
        replay_old["result"]["structuredContent"]["error"]["code"],
        "operation_conflict"
    );
    assert_eq!(sb.log_count_for("herdr_dialog_keys.log", "w1:p2"), 1);

    // Answer identical popup #2 cleanly -> transitions to `working` -> readback returns `unblocked`!
    fs::write(
        sb.mock_state.join("screen_after_keys_w1:p2"),
        "Resumed working...\n",
    )
    .unwrap();
    fs::write(sb.mock_state.join("status_after_keys_w1:p2"), "working").unwrap();
    if mcp_won {
        let r2 = claude_mcp.call_tool(
            27,
            "answer_dialog",
            json!({"to": "peer", "prompt_id": p_gen2, "choice": "2"}),
        );
        assert_ne!(r2["result"]["isError"], true, "r2: {r2}");
        assert_eq!(
            r2["result"]["structuredContent"]["data"]["status"],
            "unblocked"
        );
    } else {
        let r2 = sb.run_manage(
            &[
                "manage",
                "answer",
                "peer",
                "--prompt-id",
                &p_gen2,
                "--choice",
                "2",
                "--json",
            ],
            None,
        );
        assert!(r2.status.success());
        assert_eq!(parse_json_stdout(&r2)["data"]["status"], "unblocked");
    }
    assert_eq!(sb.log_count_for("herdr_dialog_keys.log", "w1:p2"), 2);

    // 5. Prompt disappeared before `answer_dialog` -> `operation_conflict`, 0 extra keys!
    sb.set_herdr_status("w1:p2", "blocked");
    sb.set_herdr_screen("w1:p2", YN_PROMPT_SCREEN);
    let pk_disp = claude_mcp.call_tool(30, "peek_agent", json!({"to": "peer"}));
    let p_disp = pk_disp["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    // Target unblocks before answer arrives
    sb.set_herdr_status("w1:p2", "idle");
    sb.set_herdr_screen("w1:p2", "› \n");
    let ans_disp = claude_mcp.call_tool(
        31,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_disp, "choice": "yes"}),
    );
    assert_eq!(ans_disp["result"]["isError"], true);
    assert_eq!(
        ans_disp["result"]["structuredContent"]["error"]["code"],
        "operation_conflict"
    );
    assert_eq!(sb.log_count_for("herdr_dialog_keys.log", "w1:p2"), 2);

    // 6. Prompt mutated to human-only (Hook) before `answer_dialog` -> `blocked`, 0 extra keys!
    sb.set_herdr_status("w1:p2", "blocked");
    sb.set_herdr_screen("w1:p2", YN_PROMPT_SCREEN);
    let pk_drift = claude_mcp.call_tool(32, "peek_agent", json!({"to": "peer"}));
    let p_drift = pk_drift["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_herdr_screen("w1:p2", HOOK_SCREEN);
    let ans_drift = claude_mcp.call_tool(
        33,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_drift, "choice": "yes"}),
    );
    assert_eq!(ans_drift["result"]["isError"], true);
    assert_eq!(
        ans_drift["result"]["structuredContent"]["error"]["code"],
        "blocked"
    );
    assert_eq!(sb.log_count_for("herdr_dialog_keys.log", "w1:p2"), 2);

    // 7. Expired `prompt_id` (advance `test_clock_ms.txt` past 120s TTL) -> `request_expired`, 0 keys!
    sb.set_herdr_screen("w1:p2", YN_PROMPT_SCREEN);
    let pk_exp = claude_mcp.call_tool(34, "peek_agent", json!({"to": "peer"}));
    let p_exp = pk_exp["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.state_dir.join("test_clock_ms.txt"),
        (t0 + 180_000).to_string(),
    )
    .unwrap();
    let ans_exp = claude_mcp.call_tool(
        35,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_exp, "choice": "yes"}),
    );
    assert_eq!(ans_exp["result"]["isError"], true);
    assert_eq!(
        ans_exp["result"]["structuredContent"]["error"]["code"],
        "request_expired"
    );
    assert_eq!(sb.log_count_for("herdr_dialog_keys.log", "w1:p2"), 2);

    // 8. Still-blocked escalation to human-only (Login) & Unknown read-back (`retry_safe = false`)
    //    AND `hc` host dialog answer + rejected host stderr canary sanitization!
    let pk_esc = claude_mcp.call_tool(36, "peek_agent", json!({"to": "peer"}));
    let p_esc = pk_esc["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(sb.mock_state.join("screen_after_keys_w1:p2"), LOGIN_SCREEN).unwrap();
    fs::write(sb.mock_state.join("status_after_keys_w1:p2"), "blocked").unwrap();
    let ans_esc = claude_mcp.call_tool(
        37,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_esc, "choice": "yes"}),
    );
    assert_ne!(ans_esc["result"]["isError"], true);
    let d_esc = &ans_esc["result"]["structuredContent"]["data"];
    assert_eq!(d_esc["status"], "still_blocked");
    assert_eq!(d_esc["blocking"]["requires_human"], true);
    assert!(d_esc["blocking"]["prompt_id"].is_null());

    // Unknown read-back on `hc-main` (`hc_read_fail_after_keys_t1` -> `status = "unknown"`, `retry_safe = false`)
    sb.set_hc_status("t1", "blocked");
    sb.set_hc_screen("t1", YN_PROMPT_SCREEN);
    let pk_hc = claude_mcp.call_tool(38, "peek_agent", json!({"to": "hc-main"}));
    let p_hc = pk_hc["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(sb.mock_state.join("hc_read_fail_after_keys_t1"), "1").unwrap();
    let ans_hc_unk = claude_mcp.call_tool(
        39,
        "answer_dialog",
        json!({"to": "hc-main", "prompt_id": p_hc, "choice": "y"}),
    );
    assert_eq!(ans_hc_unk["result"]["isError"], true);
    assert_eq!(
        ans_hc_unk["result"]["structuredContent"]["data"]["status"],
        "unknown"
    );
    assert_eq!(
        ans_hc_unk["result"]["structuredContent"]["data"]["retry_safe"],
        false
    );
    assert_eq!(
        ans_hc_unk["result"]["structuredContent"]["error"]["code"],
        "operation_unknown"
    );
    assert_eq!(sb.log_count_for("hc_dialog_keys.log", "t1"), 1);

    // Host stderr canary leak test on `herdr` rejected `send-keys`
    sb.set_herdr_status("w1:p2", "blocked");
    sb.set_herdr_screen("w1:p2", YN_PROMPT_SCREEN);
    let pk_can = claude_mcp.call_tool(40, "peek_agent", json!({"to": "peer"}));
    let p_can = pk_can["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(sb.mock_state.join("send_keys_mode_w1:p2"), "reject_canary").unwrap();
    let ans_rej = claude_mcp.call_tool(
        41,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_can, "choice": "no"}),
    );
    assert_eq!(ans_rej["result"]["isError"], true);
    assert!(
        !ans_rej.to_string().contains(canary_host_err),
        "host rejected stderr canary leaked into MCP error!"
    );

    claude_mcp.close();
    sb.stop_daemon();

    // 9. Create an online SQLite backup so backup files are scanned alongside SQLite/WAL/SHM/logs,
    //    verify zero `peek_agent` rows in `operations`, and verify `answer_dialog` rows store ONLY
    //    64-hex `args_sha256` + strictly allowlisted scalar/enum `outcome_json`!
    {
        let store = Store::open(&sb.state_dir, t0 + 180_000).unwrap();
        let backup_dir = sb.state_dir.join("backups");
        fs::create_dir_all(&backup_dir).unwrap();
        let backup_path = backup_dir.join("verify-manage-answer-backup.sqlite3");
        let backup_str = backup_path.to_string_lossy().into_owned();
        store
            .connection()
            .execute("VACUUM INTO ?1", [backup_str.as_str()])
            .expect("online SQLite backup should succeed");
        assert!(backup_path.exists());

        let peek_ops: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE method = 'peek_agent'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(peek_ops, 0, "peek_agent must NEVER write operations rows");

        let mut stmt = store
            .connection()
            .prepare(
                "SELECT args_sha256, state, outcome_json FROM operations WHERE method = 'answer_dialog'",
            )
            .unwrap();
        let rows: Vec<(String, String, Option<String>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(
            !rows.is_empty(),
            "expected persisted answer_dialog operation rows"
        );
        for (sha, _st, outcome) in &rows {
            assert_eq!(sha.len(), 64);
            if let Some(json_str) = outcome {
                assert!(
                    !json_str.contains("prompt_id")
                        && !json_str.contains("\"choice\"")
                        && !json_str.contains("\"keys\"")
                        && !json_str.contains("\"lines\""),
                    "answer_dialog outcome_json must contain ONLY allowlisted scalar/enum metadata: {json_str}"
                );
            }
        }
    }

    // 10. FULL-TREE BYTE-LEVEL ZERO-PERSISTENCE CANARY SCAN across SQLite, WAL, SHM, backups,
    //     `daemon.log`, and `PATMAT_MCP_LOG`!
    let canaries = [
        canary_screen_peek,
        canary_dialog_body,
        canary_hook_body,
        canary_choice_mcp,
        canary_keys_mcp,
        canary_choice_cli,
        canary_keys_cli,
        canary_unknown_flag,
        canary_host_err,
    ];
    let mut files_to_scan = Vec::new();
    collect_all_files(&sb.state_dir, &mut files_to_scan);
    if sb.mcp_log.is_file() {
        files_to_scan.push(sb.mcp_log.clone());
    }
    assert!(
        files_to_scan
            .iter()
            .any(|p| p.file_name().and_then(|n| n.to_str()) == Some("state.sqlite3")),
        "expected state.sqlite3 under state_dir"
    );
    assert!(
        files_to_scan
            .iter()
            .any(|p| p.file_name().and_then(|n| n.to_str())
                == Some("verify-manage-answer-backup.sqlite3")),
        "expected SQLite backup under state_dir/backups"
    );
    for file in &files_to_scan {
        let raw = fs::read(file).unwrap();
        for c in &canaries {
            assert!(
                !bytes_contain(&raw, c.as_bytes()),
                "ZERO-PERSISTENCE VIOLATION: canary {c} found in {}",
                file.display()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// AC4: Parent observability vs management-turn non-interference, parent
//      control of own turns, peers, LegacyBasic, canceled local confirmation,
//      legacy daemon capability gate, and `dsh` protection
// ---------------------------------------------------------------------------

#[test]
fn ac4_parent_observability_management_turn_isolation_peers_legacy_and_auth_denial() {
    let sb = ManageControlSandbox::new("pm37-ac4-");
    sb.setup_desktop_clients();
    sb.add_herdr_dsh_agent("w1:p9", "dsh-agent");

    // 1. Parent `lead` spawns sub-agent `worker` without an initial prompt.
    let sp = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "worker",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "spawn failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let worker_pane = parse_json_stdout(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Full Desktop MCP (`claude-desktop`) starts Turn 1 on `worker` via `send_message`.
    let mut claude_mcp = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude_mcp.initialize();
    let mgmt_t1 = claude_mcp.call_tool(
        10,
        "send_message",
        json!({"to": "worker", "body": "management owned turn 1"}),
    );
    assert_ne!(mgmt_t1["result"]["isError"], true, "mgmt send: {mgmt_t1}");
    assert_eq!(mgmt_t1["result"]["structuredContent"]["data"]["turn"], 1);

    // Worker blocks on an approval dialog during Turn 1 (management-owned).
    sb.set_herdr_status(&worker_pane, "blocked");
    sb.set_herdr_screen(&worker_pane, APPROVAL_MENU_SCREEN);

    // Management peeks and gets `p_mgmt`.
    let mgmt_pk = claude_mcp.call_tool(11, "peek_agent", json!({"to": "worker"}));
    assert_ne!(mgmt_pk["result"]["isError"], true);
    let p_mgmt = mgmt_pk["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        mgmt_pk["result"]["structuredContent"]["data"]["blocking"]["management_answerable"],
        true
    );

    // 3. Parent CAN observe `worker` via `patmat peek worker`, gets `parent_answerable = false`
    //    and `prompt_id = null`, and MUST NOT invalidate `p_mgmt`!
    let parent_pk = sb.run_herdr_as("w1:p1", &["peek", "worker", "--json"], None);
    assert!(
        parent_pk.status.success(),
        "parent must be able to observe own sub-agent during management turn: {}",
        String::from_utf8_lossy(&parent_pk.stderr)
    );
    let pp_data = &parse_json_stdout(&parent_pk)["data"];
    assert_eq!(pp_data["turn"], 1);
    assert_eq!(pp_data["host_status"], "blocked");
    assert_eq!(pp_data["blocking"]["parent_answerable"], false);
    assert!(pp_data["blocking"]["prompt_id"].is_null());

    // 4. Parent MUST be forbidden from `steer`, `stop`, `stop --abandon`, `answer` (including with
    //    stolen `p_mgmt`), and `dismiss --force` during the management-owned turn (0 host actions)!
    let deliv_before = sb.log_lines("herdr_deliveries.jsonl").len();
    let parent_steer = sb.run_herdr_as("w1:p1", &["steer", "worker", "--json"], Some("hijack"));
    assert_ne!(parent_steer.status.code(), Some(0));
    assert_eq!(
        parse_json_stdout(&parent_steer)["error"]["code"],
        "not_authorized"
    );

    let parent_stop = sb.run_herdr_as("w1:p1", &["stop", "worker", "--json"], None);
    assert_ne!(parent_stop.status.code(), Some(0));
    assert_eq!(
        parse_json_stdout(&parent_stop)["error"]["code"],
        "not_authorized"
    );

    let parent_abandon = sb.run_herdr_as(
        "w1:p1",
        &["stop", "worker", "--turn", "1", "--abandon", "--json"],
        None,
    );
    assert_ne!(parent_abandon.status.code(), Some(0));
    assert_eq!(
        parse_json_stdout(&parent_abandon)["error"]["code"],
        "not_authorized"
    );

    let parent_ans = sb.run_herdr_as(
        "w1:p1",
        &[
            "answer",
            "worker",
            "--prompt-id",
            &p_mgmt,
            "--choice",
            "1",
            "--json",
        ],
        None,
    );
    assert_ne!(parent_ans.status.code(), Some(0));
    let pa_code = parse_json_stdout(&parent_ans)["error"]["code"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        pa_code == "not_authorized" || pa_code == "not_parent",
        "unexpected parent answer rejection code: {pa_code}"
    );

    let parent_dismiss =
        sb.run_herdr_as("w1:p1", &["dismiss", "worker", "--force", "--json"], None);
    assert_ne!(parent_dismiss.status.code(), Some(0));
    assert_eq!(
        parse_json_stdout(&parent_dismiss)["error"]["code"],
        "not_authorized"
    );

    assert_eq!(sb.log_lines("herdr_deliveries.jsonl").len(), deliv_before);
    assert_eq!(sb.log_count_for("herdr_interrupts.log", &worker_pane), 0);
    assert_eq!(sb.log_count_for("herdr_dialog_keys.log", &worker_pane), 0);
    assert_eq!(sb.log_lines("herdr_closes.log").len(), 0);

    // Management's original `p_mgmt` MUST STILL BE VALID after parent's peek & rejected answer!
    fs::write(
        sb.mock_state
            .join(format!("screen_after_keys_{worker_pane}")),
        "Resumed management turn...\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state
            .join(format!("status_after_keys_{worker_pane}")),
        "working",
    )
    .unwrap();
    let mgmt_ans = claude_mcp.call_tool(
        12,
        "answer_dialog",
        json!({"to": "worker", "prompt_id": p_mgmt, "choice": "1"}),
    );
    assert_ne!(
        mgmt_ans["result"]["isError"], true,
        "p_mgmt must survive parent peek/denials: {mgmt_ans}"
    );
    assert_eq!(
        mgmt_ans["result"]["structuredContent"]["data"]["status"],
        "unblocked"
    );
    assert_eq!(sb.log_count_for("herdr_dialog_keys.log", &worker_pane), 1);

    // Management interrupts Turn 1 cleanly so parent can start Turn 2.
    let mgmt_int = claude_mcp.call_tool(
        13,
        "interrupt_agent",
        json!({"to": "worker", "turn": 1, "timeout_seconds": 2}),
    );
    assert_ne!(mgmt_int["result"]["isError"], true);
    assert_eq!(sb.log_count_for("herdr_interrupts.log", &worker_pane), 1);

    // 5. Parent initiates Turn 2 (`patmat ask worker`) and retains FULL control (`peek` -> `answer`,
    //    `steer`, `stop`) on its own turn!
    sb.set_herdr_screen(&worker_pane, "› \n");
    let parent_t2 = sb.run_herdr_as("w1:p1", &["ask", "worker", "--json"], Some("parent turn 2"));
    assert!(parent_t2.status.success());
    let parent_t2_json = parse_json_stdout(&parent_t2);
    assert_eq!(parent_t2_json["data"]["delivery"], "delivered");
    assert_eq!(parent_t2_json["data"]["turn"], 2);

    sb.set_herdr_status(&worker_pane, "blocked");
    sb.set_herdr_screen(&worker_pane, APPROVAL_MENU_SCREEN);
    let p_pk2 = sb.run_herdr_as("w1:p1", &["peek", "worker", "--json"], None);
    assert!(p_pk2.status.success());
    let p_prompt2 = parse_json_stdout(&p_pk2)["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        parse_json_stdout(&p_pk2)["data"]["blocking"]["parent_answerable"],
        true
    );

    fs::write(
        sb.mock_state
            .join(format!("screen_after_keys_{worker_pane}")),
        "Working on parent turn 2...\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state
            .join(format!("status_after_keys_{worker_pane}")),
        "working",
    )
    .unwrap();
    let p_ans2 = sb.run_herdr_as(
        "w1:p1",
        &[
            "answer",
            "worker",
            "--prompt-id",
            &p_prompt2,
            "--choice",
            "1",
            "--json",
        ],
        None,
    );
    assert!(
        p_ans2.status.success(),
        "parent answer on own turn failed: {}",
        String::from_utf8_lossy(&p_ans2.stderr)
    );
    assert_eq!(parse_json_stdout(&p_ans2)["data"]["status"], "unblocked");

    let p_steer2 = sb.run_herdr_as(
        "w1:p1",
        &["steer", "worker", "--json"],
        Some("focus on tests"),
    );
    assert!(
        p_steer2.status.success(),
        "parent steer on own turn failed: {}",
        String::from_utf8_lossy(&p_steer2.stderr)
    );

    let p_stop2 = sb.run_herdr_as("w1:p1", &["stop", "worker", "--turn", "2", "--json"], None);
    assert!(
        p_stop2.status.success(),
        "parent stop on own turn failed: {}",
        String::from_utf8_lossy(&p_stop2.stderr)
    );
    assert_eq!(
        parse_json_stdout(&p_stop2)["data"]["stop_status"],
        "interrupted"
    );

    // 6. Ordinary peer (`w1:p2`) MUST NOT observe/control `worker` or invoke management RPCs!
    let peer_pk = sb.run_herdr_as("w1:p2", &["peek", "worker", "--json"], None);
    assert_ne!(peer_pk.status.code(), Some(0));
    assert_eq!(parse_json_stdout(&peer_pk)["error"]["code"], "not_parent");

    let peer_stop = sb.run_herdr_as("w1:p2", &["stop", "worker", "--json"], None);
    assert_ne!(peer_stop.status.code(), Some(0));
    assert_eq!(parse_json_stdout(&peer_stop)["error"]["code"], "not_parent");

    for mgmt_method in ["peek_agent", "interrupt_agent", "answer_dialog"] {
        let resp = raw_ipc_call(&sb.socket_path, ClientKind::Cli, mgmt_method, json!({}));
        assert!(
            resp.error.is_some(),
            "ordinary ClientKind::Cli must NEVER invoke management RPC {mgmt_method}"
        );
    }

    // 7. Legacy pairing (`deepseek-desktop` at `LegacyBasic`): strictly 3 tools, -32602 on #37 tools!
    let reads_before_legacy = sb.log_lines("herdr_reads.log").len();
    let ints_before_legacy = sb.log_lines("herdr_interrupts.log").len();
    let keys_before_legacy = sb.log_lines("herdr_dialog_keys.log").len();

    let mut ds_legacy = sb.spawn_manage_mcp("deepseek-desktop");
    let _ = ds_legacy.initialize();
    let legacy_tools: Vec<String> = ds_legacy.tools_list(2)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(legacy_tools, vec!["list_agents", "ask_agent", "get_result"]);
    for t in ["peek_agent", "interrupt_agent", "answer_dialog"] {
        let r = ds_legacy.call_tool(3, t, json!({"to": "peer"}));
        assert_eq!(
            r["error"]["code"], -32602,
            "LegacyBasic must return -32602 for {t}"
        );
    }
    ds_legacy.close();
    assert_eq!(sb.log_lines("herdr_reads.log").len(), reads_before_legacy);
    assert_eq!(
        sb.log_lines("herdr_interrupts.log").len(),
        ints_before_legacy
    );
    assert_eq!(
        sb.log_lines("herdr_dialog_keys.log").len(),
        keys_before_legacy
    );

    // 8. Upgrade `deepseek-desktop` (ambiguous provenance) to `Full`:
    //    Canceled local confirmation (`test_sensitive_auth_policy.json = {"mode":"deny"}`) MUST
    //    reject `peek_agent`, `interrupt_agent`, and `answer_dialog` with `auth_denied` and 0 host calls!
    let upg = sb.run_manage(&["manage", "upgrade", "deepseek-desktop", "--json"], None);
    assert!(upg.status.success());

    fs::write(
        sb.state_dir.join("test_sensitive_auth_policy.json"),
        json!({"mode": "deny"}).to_string(),
    )
    .unwrap();
    let mut ds_full = sb.spawn_manage_mcp("deepseek-desktop");
    let _ = ds_full.initialize();

    let r_before_deny = sb.log_lines("herdr_reads.log").len();
    let i_before_deny = sb.log_lines("herdr_interrupts.log").len();
    let k_before_deny = sb.log_lines("herdr_dialog_keys.log").len();

    let ds_pk_deny = ds_full.call_tool(20, "peek_agent", json!({"to": "peer"}));
    assert_eq!(ds_pk_deny["result"]["isError"], true);
    assert_eq!(
        ds_pk_deny["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );

    let ds_int_deny = ds_full.call_tool(21, "interrupt_agent", json!({"to": "peer"}));
    assert_eq!(ds_int_deny["result"]["isError"], true);
    assert_eq!(
        ds_int_deny["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );

    let ds_ans_deny = ds_full.call_tool(
        22,
        "answer_dialog",
        json!({
            "to": "peer",
            "prompt_id": "prm_0123456789abcdef0123456789abcdef",
            "choice": "1"
        }),
    );
    assert_eq!(ds_ans_deny["result"]["isError"], true);
    assert_eq!(
        ds_ans_deny["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );

    assert_eq!(sb.log_lines("herdr_reads.log").len(), r_before_deny);
    assert_eq!(sb.log_lines("herdr_interrupts.log").len(), i_before_deny);
    assert_eq!(sb.log_lines("herdr_dialog_keys.log").len(), k_before_deny);

    // Approving local confirmation lets `deepseek-desktop` succeed cleanly!
    fs::write(
        sb.state_dir.join("test_sensitive_auth_policy.json"),
        json!({"mode": "approve"}).to_string(),
    )
    .unwrap();
    let ds_pk_ok = ds_full.call_tool(23, "peek_agent", json!({"to": "peer"}));
    assert_ne!(ds_pk_ok["result"]["isError"], true);
    ds_full.close();

    // 9. Canceled CLI local auth & `--yes` bypass rejection: exit 9 / exit 2, 0 host actions!
    let yes_bypass = sb.run_manage(&["manage", "peek", "peer", "--yes"], None);
    assert_eq!(yes_bypass.status.code(), Some(2));

    fs::write(
        sb.state_dir.join("test_auth_policy.json"),
        json!({"mode": "deny"}).to_string(),
    )
    .unwrap();
    let r_before_cli_deny = sb.log_lines("herdr_reads.log").len();
    let cli_pk_deny = sb.run_manage(&["manage", "peek", "peer", "--json"], None);
    assert_eq!(cli_pk_deny.status.code(), Some(9));
    assert_eq!(
        parse_json_stdout(&cli_pk_deny)["error"]["code"],
        "auth_denied"
    );
    let cli_int_deny = sb.run_manage(&["manage", "interrupt", "peer", "--json"], None);
    assert_eq!(cli_int_deny.status.code(), Some(9));
    let cli_ans_deny = sb.run_manage(
        &[
            "manage",
            "answer",
            "peer",
            "--prompt-id",
            "prm_0123456789abcdef0123456789abcdef",
            "--choice",
            "1",
            "--json",
        ],
        None,
    );
    assert_eq!(cli_ans_deny.status.code(), Some(9));
    assert_eq!(sb.log_lines("herdr_reads.log").len(), r_before_cli_deny);

    // Restore CLI auth for `dsh` checks.
    fs::write(
        sb.state_dir.join("test_auth_policy.json"),
        json!({"mode": "approve"}).to_string(),
    )
    .unwrap();

    // 10. `dsh` target: `peek_agent` skips pane screen read & issues NO prompt_id;
    //     `interrupt_agent` & `answer_dialog` fail closed with `client_unsupported` (exit 12)!
    let dsh_reads_before = sb.log_count_for("herdr_reads.log", "w1:p9");
    let dsh_pk = claude_mcp.call_tool(30, "peek_agent", json!({"to": "dsh-agent"}));
    assert_ne!(dsh_pk["result"]["isError"], true);
    assert!(dsh_pk["result"]["structuredContent"]["data"]["blocking"].is_null());
    assert_eq!(
        sb.log_count_for("herdr_reads.log", "w1:p9"),
        dsh_reads_before
    );

    let dsh_int = sb.run_manage(&["manage", "interrupt", "dsh-agent", "--json"], None);
    assert_eq!(dsh_int.status.code(), Some(12));
    assert_eq!(
        parse_json_stdout(&dsh_int)["error"]["code"],
        "client_unsupported"
    );
    assert_eq!(sb.log_count_for("herdr_interrupts.log", "w1:p9"), 0);

    let dsh_ans = sb.run_manage(
        &[
            "manage",
            "answer",
            "dsh-agent",
            "--prompt-id",
            "prm_0123456789abcdef0123456789abcdef",
            "--choice",
            "1",
            "--json",
        ],
        None,
    );
    assert_eq!(dsh_ans.status.code(), Some(12));
    assert_eq!(
        parse_json_stdout(&dsh_ans)["error"]["code"],
        "client_unsupported"
    );
    assert_eq!(sb.log_count_for("herdr_dialog_keys.log", "w1:p9"), 0);

    claude_mcp.close();
}

#[test]
fn legacy_daemon_without_observe_control_capability_fails_closed_exit_12() {
    let sb = ManageControlSandbox::new("pm37-cap-");
    let sock_path = sb.socket_path.clone();
    let listener = UnixListener::bind(&sock_path).unwrap();
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    // Start a mock legacy daemon advertising all capabilities EXCEPT `management.observe_control.v1`.
    let handle = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let legacy_caps: Vec<String> = DAEMON_CAPABILITIES
            .iter()
            .copied()
            .filter(|c| *c != capability::MANAGEMENT_OBSERVE_CONTROL_V1)
            .map(str::to_string)
            .collect();
        while !stop_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut writer = BufWriter::new(stream);
                    while let Ok(Some(frame)) = read_frame(&mut reader, MAX_FRAME_BYTES) {
                        if let Ok(req) = parse_request(&frame) {
                            if req.method == "hello" {
                                let res = HelloResult {
                                    proto: PROTO_VERSION,
                                    daemon_version: "0.1.0-legacy".into(),
                                    schema_version: 4,
                                    daemon_id: "dmn_legacy_test".into(),
                                    pid: std::process::id(),
                                    max_frame_bytes: MAX_FRAME_BYTES,
                                    build_revision: None,
                                    daemon_executable: None,
                                    daemon_binary_sha256: None,
                                    capabilities: legacy_caps.clone(),
                                };
                                let resp =
                                    RpcResponse::ok(req.id, serde_json::to_value(res).unwrap());
                                let bytes = serde_json::to_vec(&resp).unwrap();
                                let _ = write_frame(&mut writer, &bytes);
                            } else {
                                let resp = RpcResponse::err(
                                    req.id,
                                    RpcError::new(rpc_code::UNKNOWN_METHOD, "legacy daemon"),
                                );
                                let bytes = serde_json::to_vec(&resp).unwrap();
                                let _ = write_frame(&mut writer, &bytes);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });

    for args in [
        vec!["manage", "peek", "peer", "--json"],
        vec!["manage", "interrupt", "peer", "--json"],
        vec![
            "manage",
            "answer",
            "peer",
            "--prompt-id",
            "prm_0123456789abcdef0123456789abcdef",
            "--choice",
            "1",
            "--json",
        ],
    ] {
        let out = sb.run_manage(&args, None);
        assert_eq!(
            out.status.code(),
            Some(12),
            "expected exit 12 for {args:?}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            parse_json_stdout(&out)["error"]["code"],
            "daemon_capability_unsupported"
        );
    }

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
}

#[test]
fn m4_prompt_bounded_restricted_text_answer_dialog_enforcement_and_zero_persistence() {
    let sb = ManageControlSandbox::new("pm78-m4-");
    sb.setup_desktop_clients();
    let mut claude_mcp = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude_mcp.initialize();
    let t0: i64 = 1_800_000_000_000;
    fs::write(sb.state_dir.join("test_clock_ms.txt"), t0.to_string()).unwrap();

    let text_prompt_screen = concat!(
        "Provide feedback for the next step:\n",
        "> \n",
        "Enter to submit · Esc to cancel\n"
    );
    let secret_text_prompt_screen = concat!(
        "Enter password to continue:\n",
        "> \n",
        "Enter to submit · Esc to cancel\n"
    );
    let canary_mcp_text = "CANARY_M4_MCP_RESTRICTED_TEXT_78";
    let canary_cli_text = "CANARY_M4_CLI_RESTRICTED_TEXT_78";
    let canary_bad_ctrl = "CANARY_M4_BAD_CTRL\nrm -rf /";

    // 1. Choice-only prompt: text_input is absent; sending prompt_text MUST fail WITHOUT consuming prompt_id!
    sb.set_herdr_status("w1:p2", "blocked");
    sb.set_herdr_screen("w1:p2", APPROVAL_MENU_SCREEN);
    let pk_choice = claude_mcp.call_tool(1, "peek_agent", json!({"to": "peer"}));
    assert_ne!(pk_choice["result"]["isError"], true);
    let blk_choice = &pk_choice["result"]["structuredContent"]["data"]["blocking"];
    assert!(
        blk_choice.get("text_input").is_none() || blk_choice["text_input"].is_null(),
        "choice-only prompt must NOT advertise text_input: {blk_choice}"
    );
    let p_choice = blk_choice["prompt_id"].as_str().unwrap().to_string();
    let rej_text_on_choice = claude_mcp.call_tool(
        2,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_choice, "prompt_text": canary_mcp_text}),
    );
    assert_eq!(rej_text_on_choice["result"]["isError"], true);
    assert_eq!(
        rej_text_on_choice["result"]["structuredContent"]["error"]["code"],
        "invalid_argument"
    );
    assert!(!rej_text_on_choice.to_string().contains(canary_mcp_text));
    assert_eq!(sb.log_lines("herdr_dialog_text.jsonl").len(), 0);

    // Original choice-only prompt_id is STILL valid after rejected prompt_text!
    fs::write(sb.mock_state.join("screen_after_keys_w1:p2"), "› \n").unwrap();
    fs::write(sb.mock_state.join("status_after_keys_w1:p2"), "working").unwrap();
    let ok_choice = claude_mcp.call_tool(
        3,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_choice, "choice": "1"}),
    );
    assert_ne!(ok_choice["result"]["isError"], true);
    assert_eq!(
        ok_choice["result"]["structuredContent"]["data"]["status"],
        "unblocked"
    );

    // 2. Security/password text prompt MUST remain requires_human with ZERO prompt_id / text_input!
    sb.set_herdr_status("w1:p2", "blocked");
    sb.set_herdr_screen("w1:p2", secret_text_prompt_screen);
    let pk_sec = claude_mcp.call_tool(4, "peek_agent", json!({"to": "peer"}));
    assert_ne!(pk_sec["result"]["isError"], true);
    let blk_sec = &pk_sec["result"]["structuredContent"]["data"]["blocking"];
    assert_eq!(blk_sec["requires_human"], true);
    assert!(blk_sec["prompt_id"].is_null());
    assert!(blk_sec.get("text_input").is_none() || blk_sec["text_input"].is_null());

    // 3. Recognized non-security text-input prompt on `herdr`: advertises text_input, rejects bad
    //    inputs (newline, oversized, both choice+prompt_text, legacy "text" key), and delivers ONCE!
    sb.set_herdr_status("w1:p2", "blocked");
    sb.set_herdr_screen("w1:p2", text_prompt_screen);
    let pk_txt = claude_mcp.call_tool(5, "peek_agent", json!({"to": "peer"}));
    assert_ne!(pk_txt["result"]["isError"], true, "peek failed: {pk_txt}");
    let blk_txt = &pk_txt["result"]["structuredContent"]["data"]["blocking"];
    assert_eq!(blk_txt["requires_human"], false);
    assert_eq!(blk_txt["text_input"]["max_bytes"], 200);
    assert_eq!(blk_txt["text_input"]["policy_id"], "single_line_no_control");
    let p_txt = blk_txt["prompt_id"].as_str().unwrap().to_string();

    // Reject multiline/control characters without echoing canary
    let rej_ctrl = claude_mcp.call_tool(
        6,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_txt, "prompt_text": canary_bad_ctrl}),
    );
    assert_eq!(rej_ctrl["result"]["isError"], true);
    assert!(!rej_ctrl.to_string().contains("CANARY_M4_BAD_CTRL"));

    // Reject oversized (>200 bytes)
    let rej_long = claude_mcp.call_tool(
        7,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_txt, "prompt_text": "a".repeat(201)}),
    );
    assert_eq!(rej_long["result"]["isError"], true);

    // Reject both choice and prompt_text
    let rej_both = claude_mcp.call_tool(
        8,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_txt, "choice": "cancel", "prompt_text": "ok"}),
    );
    assert_eq!(rej_both["result"]["isError"], true);

    // Legacy raw "text" key remains strictly rejected!
    let rej_raw_text = claude_mcp.call_tool(
        9,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_txt, "text": canary_mcp_text}),
    );
    assert_eq!(rej_raw_text["result"]["isError"], true);
    assert!(!rej_raw_text.to_string().contains(canary_mcp_text));
    assert_eq!(sb.log_lines("herdr_dialog_text.jsonl").len(), 0);

    // Valid restricted text answer succeeds ONCE and unblocks target!
    fs::write(
        sb.mock_state.join("screen_after_keys_w1:p2"),
        "Feedback applied, continuing...\n› \n",
    )
    .unwrap();
    fs::write(sb.mock_state.join("status_after_keys_w1:p2"), "working").unwrap();
    let ans_txt = claude_mcp.call_tool(
        10,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_txt, "prompt_text": canary_mcp_text}),
    );
    assert_ne!(
        ans_txt["result"]["isError"], true,
        "restricted text answer_dialog failed: {ans_txt}"
    );
    assert_eq!(
        ans_txt["result"]["structuredContent"]["data"]["status"],
        "unblocked"
    );
    assert!(!ans_txt.to_string().contains(canary_mcp_text));
    let herdr_texts = sb.log_lines("herdr_dialog_text.jsonl");
    assert_eq!(herdr_texts.len(), 1);
    let rec: Value = serde_json::from_str(&herdr_texts[0]).unwrap();
    assert_eq!(rec["pane"], "w1:p2");
    assert_eq!(rec["text"], canary_mcp_text);

    // Replay of consumed prompt_id fails with operation_conflict and zero extra sends!
    let replay_txt = claude_mcp.call_tool(
        11,
        "answer_dialog",
        json!({"to": "peer", "prompt_id": p_txt, "prompt_text": "second try"}),
    );
    assert_eq!(replay_txt["result"]["isError"], true);
    assert_eq!(
        replay_txt["result"]["structuredContent"]["error"]["code"],
        "operation_conflict"
    );
    assert_eq!(sb.log_lines("herdr_dialog_text.jsonl").len(), 1);

    // 4. CLI `--text-stdin` on `hc` target succeeds ONCE, while `--text` remains rejected!
    sb.set_hc_status("t1", "blocked");
    sb.set_hc_screen("t1", text_prompt_screen);
    let cli_pk = sb.run_manage(&["manage", "peek", "hc-main", "--json"], None);
    assert!(cli_pk.status.success());
    let cli_pk_json = parse_json_stdout(&cli_pk);
    let hc_pid = cli_pk_json["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        cli_pk_json["data"]["blocking"]["text_input"]["max_bytes"],
        200
    );

    let cli_rej = sb.run_manage(
        &[
            "manage",
            "answer",
            "hc-main",
            "--prompt-id",
            &hc_pid,
            "--text",
            canary_cli_text,
            "--json",
        ],
        None,
    );
    assert_eq!(cli_rej.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&cli_rej.stdout).contains(canary_cli_text));
    assert!(!String::from_utf8_lossy(&cli_rej.stderr).contains(canary_cli_text));

    fs::write(sb.mock_state.join("hc_screen_after_keys_t1"), "› \n").unwrap();
    fs::write(sb.mock_state.join("hc_status_after_keys_t1"), "working").unwrap();
    let cli_ans = sb.run_manage(
        &[
            "manage",
            "answer",
            "hc-main",
            "--prompt-id",
            &hc_pid,
            "--text-stdin",
            "--json",
        ],
        Some(&format!("{canary_cli_text}\n")),
    );
    assert!(
        cli_ans.status.success(),
        "CLI --text-stdin answer failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_ans.stdout),
        String::from_utf8_lossy(&cli_ans.stderr)
    );
    let cli_ans_json = parse_json_stdout(&cli_ans);
    assert_eq!(cli_ans_json["data"]["status"], "unblocked");
    assert!(!cli_ans_json.to_string().contains(canary_cli_text));
    let hc_texts = sb.log_lines("hc_dialog_text.jsonl");
    assert_eq!(hc_texts.len(), 1);
    let hc_rec: Value = serde_json::from_str(&hc_texts[0]).unwrap();
    assert_eq!(hc_rec["addr"], "t1");
    assert_eq!(hc_rec["text"], canary_cli_text);

    claude_mcp.close();
    sb.stop_daemon();

    // 5. Full-tree zero-persistence scan (SQLite, WAL, SHM, backup, logs) + verify `args_sha256`
    //    does NOT contain an offline-guessable bare digest of raw `prompt_text`!
    {
        let store = Store::open(&sb.state_dir, t0 + 180_000).unwrap();
        let backup_path = sb.state_dir.join("verify-m4-backup.sqlite3");
        store
            .connection()
            .execute("VACUUM INTO ?1", [backup_path.to_str().unwrap()])
            .unwrap();
        let raw_mcp_args_json = serde_json::to_vec(&json!({
            "to": "peer",
            "prompt_id": p_txt,
            "prompt_text": canary_mcp_text
        }))
        .unwrap();
        let raw_cli_args_json = serde_json::to_vec(&json!({
            "to": "hc-main",
            "prompt_id": hc_pid,
            "prompt_text": canary_cli_text
        }))
        .unwrap();
        let bad_mcp_sha = patmat_store::sha256_hex(&raw_mcp_args_json);
        let bad_cli_sha = patmat_store::sha256_hex(&raw_cli_args_json);
        let mut stmt = store
            .connection()
            .prepare("SELECT args_sha256 FROM operations WHERE method = 'answer_dialog'")
            .unwrap();
        let shas: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(shas.len() >= 2);
        assert!(
            !shas.contains(&bad_mcp_sha) && !shas.contains(&bad_cli_sha),
            "operations.args_sha256 must NOT store an offline-guessable bare hash of raw prompt_text!"
        );
    }

    let mut files_to_scan = Vec::new();
    collect_all_files(&sb.state_dir, &mut files_to_scan);
    if sb.mcp_log.is_file() {
        files_to_scan.push(sb.mcp_log.clone());
    }
    for path in &files_to_scan {
        let bytes = fs::read(path).unwrap_or_default();
        for canary in [canary_mcp_text, canary_cli_text, "CANARY_M4_BAD_CTRL"] {
            assert!(
                !bytes.windows(canary.len()).any(|w| w == canary.as_bytes()),
                "zero-persistence violation: found {canary} in {}",
                path.display()
            );
        }
    }
}

#[test]
fn m4_parent_text_rejects_management_owned_turn() {
    let sb = ManageControlSandbox::new("pm78-m4-mgmt-");
    sb.setup_desktop_clients();
    let t0: i64 = 1_800_000_000_000;
    fs::write(sb.state_dir.join("test_clock_ms.txt"), t0.to_string()).unwrap();

    // 1. Parent `lead@w1:p1` spawns sub-agent `worker` without an initial prompt.
    let sp = sb.run_herdr_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "worker",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "spawn failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let worker_pane = parse_json_stdout(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Full Desktop MCP (`claude-desktop`) starts Turn 1 on `worker` via `send_message`.
    let mut claude_mcp = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude_mcp.initialize();
    let mgmt_t1 = claude_mcp.call_tool(
        10,
        "send_message",
        json!({"to": "worker", "body": "management owned turn 1 for text dialog"}),
    );
    assert_ne!(mgmt_t1["result"]["isError"], true, "mgmt send: {mgmt_t1}");
    assert_eq!(mgmt_t1["result"]["structuredContent"]["data"]["turn"], 1);

    // Worker blocks on a recognized non-security restricted-text prompt during the management turn.
    let text_prompt_screen =
        "Provide feedback for the next step:\n> \nEnter to submit · Esc to cancel\n";
    sb.set_herdr_status(&worker_pane, "blocked");
    sb.set_herdr_screen(&worker_pane, text_prompt_screen);

    // 3. Management `peek_agent` receives `p_mgmt` WITH `text_input`.
    let mgmt_pk = claude_mcp.call_tool(11, "peek_agent", json!({"to": "worker"}));
    assert_ne!(mgmt_pk["result"]["isError"], true);
    let mgmt_blk = &mgmt_pk["result"]["structuredContent"]["data"]["blocking"];
    let p_mgmt = mgmt_blk["prompt_id"].as_str().unwrap().to_string();
    assert_eq!(mgmt_blk["management_answerable"], true);
    assert_eq!(mgmt_blk["text_input"]["max_bytes"], 200);
    assert_eq!(
        mgmt_blk["text_input"]["policy_id"],
        "single_line_no_control"
    );

    // 4. Parent `patmat peek worker` can observe status/screen, MUST receive
    //    `parent_answerable = false`, `prompt_id = null`, `text_input = null`, and MUST NOT
    //    invalidate `p_mgmt`!
    let parent_pk = sb.run_herdr_as("w1:p1", &["peek", "worker", "--json"], None);
    assert!(
        parent_pk.status.success(),
        "parent peek failed: {}",
        String::from_utf8_lossy(&parent_pk.stderr)
    );
    let pp_blk = &parse_json_stdout(&parent_pk)["data"]["blocking"];
    assert_eq!(pp_blk["parent_answerable"], false);
    assert!(pp_blk["prompt_id"].is_null());
    assert!(
        pp_blk.get("text_input").is_none() || pp_blk["text_input"].is_null(),
        "parent peek MUST NOT advertise text_input on management-owned turn: {pp_blk}"
    );

    // 5. Parent CLI `--text-stdin` (using stolen `p_mgmt` AND a forged prompt_id) MUST fail with
    //    `not_authorized` (exit 9), zero host dialog text writes, and zero canary echo!
    let parent_canary = "CANARY_PARENT_HIJACK_MGMT_TURN_78";
    for pid in [p_mgmt.as_str(), "prm_0123456789abcdef0123456789abcdef"] {
        let parent_ans = sb.run_herdr_as(
            "w1:p1",
            &[
                "answer",
                "worker",
                "--prompt-id",
                pid,
                "--text-stdin",
                "--json",
            ],
            Some(&format!("{parent_canary}\n")),
        );
        assert_eq!(
            parent_ans.status.code(),
            Some(9),
            "parent text answer on mgmt turn must exit 9: stdout={} stderr={}",
            String::from_utf8_lossy(&parent_ans.stdout),
            String::from_utf8_lossy(&parent_ans.stderr)
        );
        let stdout_s = String::from_utf8_lossy(&parent_ans.stdout);
        let stderr_s = String::from_utf8_lossy(&parent_ans.stderr);
        assert!(!stdout_s.contains(parent_canary));
        assert!(!stderr_s.contains(parent_canary));
        assert_eq!(
            parse_json_stdout(&parent_ans)["error"]["code"],
            "not_authorized"
        );
    }

    // Ordinary parent MCP `answer` with `prompt_text` MUST also be rejected fail-closed!
    let mcp_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "answer",
            "arguments": {
                "child": "worker",
                "prompt_id": p_mgmt,
                "prompt_text": parent_canary
            }
        }
    });
    let parent_mcp_out = sb.run_herdr_as("w1:p1", &["mcp"], Some(&format!("{mcp_req}\n")));
    assert!(parent_mcp_out.status.success());
    let parent_mcp_line = String::from_utf8_lossy(&parent_mcp_out.stdout)
        .lines()
        .next()
        .unwrap()
        .to_string();
    assert!(!parent_mcp_line.contains(parent_canary));
    let parent_mcp_val: Value = serde_json::from_str(&parent_mcp_line).unwrap();
    assert_eq!(parent_mcp_val["result"]["isError"], true);
    assert_eq!(
        parent_mcp_val["result"]["structuredContent"]["error"]["code"],
        "not_authorized"
    );
    assert_eq!(
        sb.log_lines("herdr_dialog_text.jsonl").len(),
        0,
        "rejected parent text answers MUST execute ZERO host text sends"
    );

    // 6. Management's own `p_mgmt` MUST STILL be intact and succeed with `prompt_text`!
    let mgmt_canary = "CANARY_MGMT_OWNED_TEXT_OK_78";
    fs::write(
        sb.mock_state
            .join(format!("screen_after_keys_{worker_pane}")),
        "Applied management text.\n› \n",
    )
    .unwrap();
    fs::write(
        sb.mock_state
            .join(format!("status_after_keys_{worker_pane}")),
        "working",
    )
    .unwrap();
    let mgmt_ans = claude_mcp.call_tool(
        12,
        "answer_dialog",
        json!({"to": "worker", "prompt_id": p_mgmt, "prompt_text": mgmt_canary}),
    );
    assert_ne!(
        mgmt_ans["result"]["isError"], true,
        "management answer_dialog after parent rejection should succeed: {mgmt_ans}"
    );
    assert_eq!(
        mgmt_ans["result"]["structuredContent"]["data"]["status"],
        "unblocked"
    );
    let sent = sb.log_lines("herdr_dialog_text.jsonl");
    assert_eq!(sent.len(), 1);
    let rec: Value = serde_json::from_str(&sent[0]).unwrap();
    assert_eq!(rec["pane"], worker_pane);
    assert_eq!(rec["text"], mgmt_canary);

    claude_mcp.close();
    sb.stop_daemon();

    let mut files_to_scan = Vec::new();
    collect_all_files(&sb.state_dir, &mut files_to_scan);
    if sb.mcp_log.is_file() {
        files_to_scan.push(sb.mcp_log.clone());
    }
    for path in &files_to_scan {
        let bytes = fs::read(path).unwrap_or_default();
        for canary in [parent_canary, mgmt_canary] {
            assert!(
                !bytes.windows(canary.len()).any(|w| w == canary.as_bytes()),
                "zero-persistence violation: found {canary} in {}",
                path.display()
            );
        }
    }
}

fn raw_ipc_call(
    socket: &Path,
    client_kind: ClientKind,
    method: &str,
    params: Value,
) -> RpcResponse {
    let stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = BufWriter::new(stream);
    let hello = RpcRequest {
        jsonrpc: "2.0".into(),
        id: json!(1),
        method: "hello".into(),
        params: serde_json::to_value(HelloParams {
            proto: PROTO_VERSION,
            client_version: env!("CARGO_PKG_VERSION").into(),
            client_kind,
            capabilities: Vec::new(),
        })
        .unwrap(),
    };
    let hello_bytes = serde_json::to_vec(&hello).unwrap();
    write_frame(&mut writer, &hello_bytes).unwrap();
    let hello_raw = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
    let hello_resp: RpcResponse = serde_json::from_slice(&hello_raw).unwrap();
    assert!(hello_resp.error.is_none(), "hello failed: {hello_resp:?}");

    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: json!(2),
        method: method.into(),
        params,
    };
    let req_bytes = serde_json::to_vec(&req).unwrap();
    write_frame(&mut writer, &req_bytes).unwrap();
    let raw = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[test]
fn batch4_answer_dialog_capability_gate_mcp_null_and_log_byte_count_redaction() {
    // Part A: Legacy daemon advertising `MANAGEMENT_OBSERVE_CONTROL_V1` but NOT
    // `MANAGED_ANSWER_TEXT_V1`:
    //   - `patmat manage answer --text-stdin` MUST fail closed with exit 12
    //     (`daemon_capability_unsupported`) BEFORE calling `manage_authorize`!
    //   - Desktop MCP `answer_dialog` with `prompt_text` MUST also fail closed with
    //     `daemon_capability_unsupported`!
    {
        let sb = ManageControlSandbox::new("pm-b4-cap-");
        // Pair desktop client against the real daemon first, then stop the real daemon and bind a
        // legacy mock daemon advertising `MANAGEMENT_OBSERVE_CONTROL_V1` WITHOUT
        // `MANAGED_ANSWER_TEXT_V1` so we test BOTH CLI `manage answer --text-stdin` AND Desktop
        // MCP `answer_dialog` with `prompt_text`.
        sb.setup_desktop_clients();
        sb.stop_daemon();
        let sock_path = sb.socket_path.clone();
        let listener = UnixListener::bind(&sock_path).unwrap();
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let allow_desktop_connect = Arc::new(AtomicBool::new(false));
        let allow_desktop_bg = Arc::clone(&allow_desktop_connect);
        let saw_auth_or_answer = Arc::new(AtomicBool::new(false));
        let saw_auth_bg = Arc::clone(&saw_auth_or_answer);
        let saw_answer_dialog = Arc::new(AtomicBool::new(false));
        let saw_answer_bg = Arc::clone(&saw_answer_dialog);

        let handle = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let caps_without_text: Vec<String> = DAEMON_CAPABILITIES
                .iter()
                .copied()
                .filter(|c| *c != capability::MANAGED_ANSWER_TEXT_V1)
                .map(str::to_string)
                .collect();
            let mut conn_handles = Vec::new();
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let caps = caps_without_text.clone();
                        let stop_conn = Arc::clone(&stop_bg);
                        let allow_desktop = Arc::clone(&allow_desktop_bg);
                        let saw_auth = Arc::clone(&saw_auth_bg);
                        let saw_answer = Arc::clone(&saw_answer_bg);
                        conn_handles.push(thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                            let mut reader = BufReader::new(stream.try_clone().unwrap());
                            let mut writer = BufWriter::new(stream);
                            while !stop_conn.load(Ordering::SeqCst) {
                                match read_frame(&mut reader, MAX_FRAME_BYTES) {
                                    Ok(Some(frame)) => {
                                        if let Ok(req) = parse_request(&frame) {
                                            if req.method == "hello" {
                                                let res = HelloResult {
                                                    proto: PROTO_VERSION,
                                                    daemon_version: "0.2.0-no-text".into(),
                                                    schema_version: 7,
                                                    daemon_id: "dmn_no_text_cap".into(),
                                                    pid: std::process::id(),
                                                    max_frame_bytes: MAX_FRAME_BYTES,
                                                    build_revision: None,
                                                    daemon_executable: None,
                                                    daemon_binary_sha256: None,
                                                    capabilities: caps.clone(),
                                                };
                                                let resp = RpcResponse::ok(
                                                    req.id,
                                                    serde_json::to_value(res).unwrap(),
                                                );
                                                let bytes = serde_json::to_vec(&resp).unwrap();
                                                let _ = write_frame(&mut writer, &bytes);
                                            } else if req.method == "manage_authorize"
                                                && allow_desktop.load(Ordering::SeqCst)
                                            {
                                                let res = json!({
                                                    "grant_id": null,
                                                    "principal_id": "desktop:claude-desktop",
                                                    "connection_id": "conn_mock_legacy",
                                                    "conversation_id": "conv_mock_legacy",
                                                    "management_scope": "full",
                                                    "provenance_ambiguous": false
                                                });
                                                let resp = RpcResponse::ok(req.id, res);
                                                let bytes = serde_json::to_vec(&resp).unwrap();
                                                let _ = write_frame(&mut writer, &bytes);
                                            } else if req.method == "ping" {
                                                let resp =
                                                    RpcResponse::ok(req.id, json!({"ok": true}));
                                                let bytes = serde_json::to_vec(&resp).unwrap();
                                                let _ = write_frame(&mut writer, &bytes);
                                            } else {
                                                if req.method == "answer_dialog" {
                                                    saw_answer.store(true, Ordering::SeqCst);
                                                }
                                                saw_auth.store(true, Ordering::SeqCst);
                                                let resp = RpcResponse::err(
                                                    req.id,
                                                    RpcError::new(
                                                        rpc_code::UNKNOWN_METHOD,
                                                        "unexpected call",
                                                    ),
                                                );
                                                let bytes = serde_json::to_vec(&resp).unwrap();
                                                let _ = write_frame(&mut writer, &bytes);
                                            }
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(patmat_proto::FrameError::Io(io_err))
                                        if matches!(
                                            io_err.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
            for h in conn_handles {
                let _ = h.join();
            }
        });

        let out = sb.run_manage(
            &[
                "manage",
                "answer",
                "peer",
                "--prompt-id",
                "prm_0123456789abcdef0123456789abcdef",
                "--text-stdin",
                "--json",
            ],
            Some("hello-text\n"),
        );
        assert_eq!(
            out.status.code(),
            Some(12),
            "manage answer --text-stdin must fail closed with exit 12 when MANAGED_ANSWER_TEXT_V1 is absent: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            parse_json_stdout(&out)["error"]["code"],
            "daemon_capability_unsupported"
        );
        assert!(
            !saw_auth_or_answer.load(Ordering::SeqCst),
            "capability gate must fire BEFORE authorize_cli_or_session or answer_dialog RPC"
        );

        allow_desktop_connect.store(true, Ordering::SeqCst);
        let mut claude_mcp = sb.spawn_manage_mcp("claude-desktop");
        let _ = claude_mcp.initialize();
        let mcp_ans = claude_mcp.call_tool(
            1,
            "answer_dialog",
            json!({
                "to": "peer",
                "prompt_id": "prm_0123456789abcdef0123456789abcdef",
                "prompt_text": "hello-text"
            }),
        );
        assert_eq!(
            mcp_ans["result"]["isError"], true,
            "Desktop MCP answer_dialog with prompt_text must fail closed when MANAGED_ANSWER_TEXT_V1 is absent: {mcp_ans}"
        );
        assert_eq!(
            mcp_ans["result"]["structuredContent"]["error"]["code"],
            "daemon_capability_unsupported",
            "expected daemon_capability_unsupported from Desktop MCP answer_dialog: {mcp_ans}"
        );
        assert!(
            !saw_answer_dialog.load(Ordering::SeqCst),
            "Desktop MCP capability gate must fire BEFORE calling answer_dialog RPC"
        );
        claude_mcp.close();

        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }

    // Part B: Real daemon + MCP `answer_dialog` `null` compatibility (`choice: null` /
    // `prompt_text: null`) + `daemon.log` & `PATMAT_MCP_LOG` `byte_count` omission!
    {
        let sb = ManageControlSandbox::new("pm-b4-null-");
        sb.setup_desktop_clients();
        let mut claude_mcp = sb.spawn_manage_mcp("claude-desktop");
        let _ = claude_mcp.initialize();

        let text_prompt_screen = concat!(
            "Provide feedback for the next step:\n",
            "> \n",
            "Enter to submit · Esc to cancel\n"
        );

        // 1. `choice: null` + `prompt_text: "..."` succeeds!
        sb.set_herdr_status("w1:p2", "blocked");
        sb.set_herdr_screen("w1:p2", text_prompt_screen);
        let pk1 = claude_mcp.call_tool(1, "peek_agent", json!({"to": "peer"}));
        let pid1 = pk1["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
            .as_str()
            .unwrap()
            .to_string();
        fs::write(sb.mock_state.join("screen_after_keys_w1:p2"), "› \n").unwrap();
        fs::write(sb.mock_state.join("status_after_keys_w1:p2"), "working").unwrap();
        let ans1 = claude_mcp.call_tool(
            2,
            "answer_dialog",
            json!({"to": "peer", "prompt_id": pid1, "choice": null, "prompt_text": "null-choice-ok"}),
        );
        assert_ne!(
            ans1["result"]["isError"], true,
            "answer_dialog must ignore choice: null: {ans1}"
        );

        // 2. `choice: "1"` + `prompt_text: null` succeeds!
        sb.set_herdr_status("w1:p2", "blocked");
        sb.set_herdr_screen("w1:p2", APPROVAL_MENU_SCREEN);
        let pk2 = claude_mcp.call_tool(3, "peek_agent", json!({"to": "peer"}));
        let pid2 = pk2["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
            .as_str()
            .unwrap()
            .to_string();
        fs::write(sb.mock_state.join("screen_after_keys_w1:p2"), "› \n").unwrap();
        fs::write(sb.mock_state.join("status_after_keys_w1:p2"), "working").unwrap();
        let ans2 = claude_mcp.call_tool(
            4,
            "answer_dialog",
            json!({"to": "peer", "prompt_id": pid2, "choice": "1", "prompt_text": null}),
        );
        assert_ne!(
            ans2["result"]["isError"], true,
            "answer_dialog must ignore prompt_text: null: {ans2}"
        );

        // 3. Replay `pid2` to emit a `daemon.log` error entry for `answer_dialog`.
        let replay = claude_mcp.call_tool(
            5,
            "answer_dialog",
            json!({"to": "peer", "prompt_id": pid2, "choice": null, "prompt_text": "replayed"}),
        );
        assert_eq!(replay["result"]["isError"], true);

        claude_mcp.close();
        sb.stop_daemon();

        let daemon_log_raw =
            fs::read_to_string(sb.state_dir.join("logs").join("daemon.log")).unwrap();
        let mut saw_daemon_ans_err = false;
        for line in daemon_log_raw.lines().filter(|l| !l.trim().is_empty()) {
            let entry: Value = serde_json::from_str(line).unwrap();
            if entry["method"].as_str() == Some("answer_dialog") {
                assert!(
                    entry["byte_count"].is_null(),
                    "daemon.log must omit byte_count for answer_dialog: {entry}"
                );
                saw_daemon_ans_err = true;
            }
        }
        assert!(
            saw_daemon_ans_err,
            "expected answer_dialog error entry in daemon.log"
        );

        let mcp_log_raw = fs::read_to_string(&sb.mcp_log).unwrap();
        let mut saw_mcp_ans_out = false;
        for line in mcp_log_raw.lines().filter(|l| !l.trim().is_empty()) {
            let entry: Value = serde_json::from_str(line).unwrap();
            if entry["method"].as_str() == Some("tools/call:answer_dialog") {
                assert!(
                    entry["byte_count"].is_null(),
                    "PATMAT_MCP_LOG must omit byte_count for tools/call:answer_dialog: {entry}"
                );
                saw_mcp_ans_out = true;
            }
        }
        assert!(
            saw_mcp_ans_out,
            "expected tools/call:answer_dialog in PATMAT_MCP_LOG"
        );
    }
}
