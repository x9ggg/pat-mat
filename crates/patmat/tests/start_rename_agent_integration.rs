//! End-to-end Rust daemon, CLI, and MCP integration tests for Phase 3 Issue #36
//! (`[33] 独立启动 Main Agent 与安全改名`; parent #3; ADRs 0003, 0005, 0006, 0007, 0008).
//!
//! Covers every #36 acceptance criterion across BOTH `herdr` and `hc` hosts and BOTH Full
//! Management MCP (`patmat-manage`) and Explicit Management CLI (`patmat manage start/rename`):
//! 1. Independent Main Agent launch (`start_agent`) on chosen host, session, cwd, CLI or Main
//!    Agent preset (`PresetScope::Main`), name, and optional first prompt:
//!    - Never creates `spawn_relations` or `spawn_reservations` (never consumes sub-agent quota).
//!    - Never emits `parent=...` metadata on `herdr` or `HC_TERMINAL_ID` on `hc` (`--no-parent`).
//!    - Rejects sub-agent presets (`review`/`implement`), rejects `dsh` with `ClientUnsupported` (12),
//!      enforces multi-session disambiguation, scope gating (`LegacyBasic` 3-tool boundary vs `Full`),
//!      and ambiguous-provenance local user confirmation.
//!    - Launched Main Agent can peer-chat and spawn its own sub-agent.
//! 2. Separate return of `operation_id`, instance identity, and first-prompt progress or failure
//!    stage: start succeeds + first prompt fails -> original instance stays live & recoverable;
//!    `delivery_unknown` pauses target queue and NEVER auto-re-dispatches (even on replay).
//! 3. Closing initiating MCP or CLI client during run does NOT terminate the launched Main Agent
//!    (verified for BOTH start-only and with-first-prompt paths); first prompt goes through input
//!    protection (`input_nonempty` defers safely then auto-delivers once clear); original initiator
//!    recovers original result via `get_result` (by ask id and by `operation_id`) & `list_tasks`.
//! 4. Main-Agent-only safe rename (`rename_agent`):
//!    - Preserves `instance_id`, active sub-agent ownership (`spawn_relations`), pending
//!      `delivery_queue` items, open `asks`, receive addresses, and reply paths.
//!    - Rejects sub-agent rename (`NotAuthorized`), same-name impostor/collision
//!      (`OperationConflict`), and stale/exited/renamed selectors (`StaleInstance`).
//!    - Never modifies `long_term_cards` (`long_term_card_modified: false`; explicit
//!      `patmat card --remember` still required).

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

const NEW_MAIN_CODEX_SID: &str = "33333333-4444-5555-6666-777777777777";
const PEER_CODEX_SID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

struct Issue36Sandbox {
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
    herdr_main_sock: String,
    herdr_work_sock: String,
    hc_sock: String,
    project_alpha: PathBuf,
    project_beta: PathBuf,
}

impl Issue36Sandbox {
    fn new(dual_herdr_sessions: bool) -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm36-")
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

        let sock_main_path = home_dir.join("herdr-main.sock");
        let sock_work_path = home_dir.join("herdr-work.sock");
        let hc_sock_path = home_dir.join("hc.sock");
        fs::write(&sock_main_path, "").unwrap();
        fs::write(&sock_work_path, "").unwrap();
        fs::write(&hc_sock_path, "").unwrap();
        let herdr_main_sock = fs::canonicalize(&sock_main_path)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let herdr_work_sock = fs::canonicalize(&sock_work_path)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let hc_sock = fs::canonicalize(&hc_sock_path)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let sessions_val = if dual_herdr_sessions {
            json!({
                "sessions": [
                    {"name": "main", "running": true, "socket_path": herdr_main_sock},
                    {"name": "work", "running": true, "socket_path": herdr_work_sock}
                ]
            })
        } else {
            json!({
                "sessions": [
                    {"name": "main", "running": true, "socket_path": herdr_main_sock}
                ]
            })
        };
        fs::write(mock_state.join("sessions.json"), sessions_val.to_string()).unwrap();

        fs::write(
            state_dir.join("test_auth_policy.json"),
            json!({"mode": "approve"}).to_string(),
        )
        .unwrap();

        fs::write(
            mock_state.join("agents_main.json"),
            json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p1",
                            "name": "alpha",
                            "agent": "claude",
                            "agent_status": "idle",
                            "cwd": project_alpha.display().to_string(),
                            "tab_id": "t1",
                            "state_change_seq": 1,
                            "agent_session": {"value": "sess-alpha", "source": "herdr:agent_session"},
                            "tokens": {"name": "alpha", "short": "Alpha", "role": "lead", "doing": "orchestrating"}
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
                                "value": PEER_CODEX_SID,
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

        fs::write(
            mock_state.join("agents_work.json"),
            json!({
                "result": {
                    "agents": []
                }
            })
            .to_string(),
        )
        .unwrap();

        fs::write(
            mock_state.join("hc_terms.json"),
            json!([
                {
                    "address": "t1",
                    "name": "hc-lead",
                    "state": "live",
                    "reported": true,
                    "turn": 1,
                    "pid": 41001,
                    "created_ms": 1_700_000_001_000i64,
                    "cwd": project_alpha.display().to_string(),
                    "foreground": {"name": "claude", "cwd": project_alpha.display().to_string()},
                    "status": {"app": "claude", "state": "idle"},
                    "labels": {
                        "patmat.name": "hc-lead",
                        "patmat.short": "HcLead",
                        "patmat.role": "app lead"
                    }
                }
            ])
            .to_string(),
        )
        .unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        let sb = Issue36Sandbox {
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
            herdr_main_sock,
            herdr_work_sock,
            hc_sock,
            project_alpha,
            project_beta,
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

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
sock=""
if [ "${1:-}" = "--socket" ]; then
  sock="$2"
  shift 2
elif [ -n "${HERDR_SOCKET_PATH:-}" ]; then
  sock="${HERDR_SOCKET_PATH}"
fi

if [ "${1:-}" = "session" ] && [ "${2:-}" = "list" ]; then
  cat "$state/sessions.json"
  exit 0
fi

# Pick session-specific agents JSON file by socket suffix.
agents_file="$state/agents_main.json"
sess_key="main"
case "$sock" in
  *herdr-work.sock)
    agents_file="$state/agents_work.json"
    sess_key="work"
    ;;
esac

case "${1:-}" in
  workspace)
    if [ "${2:-}" = "list" ]; then
      printf '{"result":{"workspaces":[{"workspace_id":"ws-%s","focused":true}]}}\n' "$sess_key"
      exit 0
    fi
    ;;
  pane)
    sub=${2:-}; shift 2
    case "$sub" in
      get)
        pane=$1
        printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"ws-%s","tab_id":"t1"}}}\n' "$pane" "$sess_key"
        ;;
      report-metadata)
        pane=$1; shift
        jq -cn --arg s "$sess_key" --arg p "$pane" --arg a "$*" '{session:$s, pane:$p, args:$a}' >>"$state/herdr_meta.jsonl"
        short=""
        role=""
        name=""
        doing=""
        while [ $# -gt 0 ]; do
          if [ "$1" = "--token" ] && [ $# -ge 2 ]; then
            tok="$2"
            case "$tok" in
              name=*) name="${tok#name=}" ;;
              short=*) short="${tok#short=}" ;;
              role=*) role="${tok#role=}" ;;
              doing=*) doing="${tok#doing=}" ;;
            esac
            shift 2
          else
            shift
          fi
        done
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$name" --arg s "$short" --arg r "$role" --arg d "$doing" \
          '.result.agents |= map(
            if .pane_id == $p then
              (if $n != "" then .tokens.name = $n else . end)
              | (if $s != "" then .tokens.short = $s else . end)
              | (if $r != "" then .tokens.role = $r else . end)
              | (if $d != "" then .tokens.doing = $d else . end)
            else . end
          )' "$agents_file" >"$tmp"
        mv "$tmp" "$agents_file"
        printf '{"result":{"ok":true}}\n'
        ;;
      close)
        pane=$1
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(select(.pane_id != $p))' "$agents_file" >"$tmp"
        mv "$tmp" "$agents_file"
        printf '{"result":{"ok":true}}\n'
        ;;
      *)
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  tab)
    sub=${2:-}; shift 2
    case "$sub" in
      create)
        cwd="/tmp"
        label="tab"
        while [ $# -gt 0 ]; do
          case "$1" in
            --cwd) cwd="$2"; shift 2 ;;
            --label) label="$2"; shift 2 ;;
            --workspace) shift 2 ;;
            *) shift ;;
          esac
        done
        seq_file="$state/next_pane_seq"
        seq=$(cat "$seq_file" 2>/dev/null || echo 10)
        next=$((seq + 1))
        echo "$next" >"$seq_file"
        pane="w1:p${seq}"
        tab="tab-${seq}"
        jq -cn --arg s "$sess_key" --arg p "$pane" --arg t "$tab" --arg c "$cwd" --arg l "$label" \
          '{session:$s, pane:$p, tab:$t, cwd:$c, label:$l}' >"$state/pending_tab_${pane//:/_}.json"
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1},"root_pane":{"pane_id":"%s"}}}\n' "$tab" "$pane"
        ;;
      get)
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1}}}\n' "$1"
        ;;
      close|rename)
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  agent)
    sub=${2:-}; shift 2
    case "$sub" in
      list)
        cat "$agents_file"
        ;;
      get)
        target=$1
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$agents_file")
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
        elif [ -f "$state/new_agent_screen.txt" ] && [[ "$target" != "w1:p1" && "$target" != "w1:p2" ]]; then
          cat "$state/new_agent_screen.txt"
        else
          printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
        fi
        ;;
      rename)
        pane=$1; newname=$2
        jq -cn --arg s "$sess_key" --arg p "$pane" --arg n "$newname" '{session:$s, pane:$p, name:$n}' >>"$state/herdr_renames.jsonl"
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$newname" \
          '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$agents_file" >"$tmp"
        mv "$tmp" "$agents_file"
        printf '{"result":{"ok":true}}\n'
        ;;
      prompt)
        target=$1; text=$2
        jq -cn --arg s "$sess_key" --arg p "$target" --arg t "$text" '{session:$s, pane:$p, text:$t}' >>"$state/deliveries.jsonl"
        if [ -f "$state/codex_upgrade_on_prompt.sid" ]; then
          up_sid=$(cat "$state/codex_upgrade_on_prompt.sid")
          up_obj=$(jq -cn --arg v "$up_sid" '{agent:"codex", kind:"id", value:$v, source:"herdr:codex"}')
          tmp=$(mktemp)
          jq --arg p "$target" --argjson aso "$up_obj" \
            '.result.agents |= map(if (.pane_id == $p or .name == $p) and .agent == "codex" and .agent_session == null then .agent_session = $aso else . end)' \
            "$agents_file" >"$tmp"
          mv "$tmp" "$agents_file"
        fi
        if [ -f "$state/prompt_fail_${target//:/_}.mode" ] || [ -f "$state/prompt_fail_new.mode" ]; then
          mode=$(cat "$state/prompt_fail_${target//:/_}.mode" 2>/dev/null || cat "$state/prompt_fail_new.mode")
          case "$mode" in
            blocked)
              printf '{"error":{"code":"agent_blocked","message":"blocked at prompt"}}\n' >&2
              exit 1
              ;;
            reject)
              printf '{"error":{"code":"invalid_params","message":"prompt rejected by host"}}\n' >&2
              exit 1
              ;;
            unknown)
              printf 'connection reset by peer\n' >&2
              exit 1
              ;;
          esac
        fi
        tmp=$(mktemp)
        jq --arg p "$target" \
          '.result.agents |= map(if .pane_id == $p or .name == $p then .state_change_seq = ((.state_change_seq // 1) + 1) else . end)' \
          "$agents_file" >"$tmp"
        mv "$tmp" "$agents_file"
        printf '{"result":{"ok":true}}\n'
        ;;
      start)
        name=$1; shift
        kind="codex"
        pane="w1:p10"
        extra_args=()
        while [ $# -gt 0 ]; do
          case "$1" in
            --kind) kind="$2"; shift 2 ;;
            --pane) pane="$2"; shift 2 ;;
            --) shift; extra_args=("$@"); break ;;
            *) shift ;;
          esac
        done
        if [ -f "$state/start_delay_ms" ]; then
          sleep "$(cat "$state/start_delay_ms")"
        fi
        tab_meta="$state/pending_tab_${pane//:/_}.json"
        cwd=$(jq -r '.cwd // "/tmp"' "$tab_meta" 2>/dev/null || echo "/tmp")
        tab=$(jq -r '.tab // "tab-10"' "$tab_meta" 2>/dev/null || echo "tab-10")
        args_json=$(printf '%s\n' "${extra_args[@]:-}" | jq -R . | jq -s 'map(select(length > 0))')
        jq -cn --arg s "$sess_key" --arg p "$pane" --arg n "$name" --arg k "$kind" --arg c "$cwd" --argjson a "$args_json" \
          '{session:$s, pane:$p, name:$n, kind:$k, cwd:$c, args:$a}' >>"$state/herdr_starts.jsonl"
        sid="sess-${pane//:/_}"
        if [ "$kind" = "codex" ]; then
          if [ -f "$state/codex_pre_turn1_pending.flag" ]; then
            as_obj="null"
          else
            sid=$(cat "$state/new_codex_sid" 2>/dev/null || echo "33333333-4444-5555-6666-777777777777")
            as_obj=$(jq -cn --arg v "$sid" '{agent:"codex", kind:"id", value:$v, source:"herdr:codex"}')
          fi
        else
          as_obj=$(jq -cn --arg v "$sid" '{value:$v, source:"herdr:agent_session"}')
        fi
        status=$(cat "$state/new_agent_status" 2>/dev/null || echo "idle")
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$name" --arg k "$kind" --arg c "$cwd" --arg t "$tab" --arg st "$status" --argjson aso "$as_obj" \
          '.result.agents += [{
            pane_id: $p,
            name: $n,
            agent: $k,
            agent_status: $st,
            cwd: $c,
            tab_id: $t,
            terminal_id: ("term-" + $p),
            state_change_seq: 1,
            agent_session: $aso,
            tokens: {name: $n}
          }]' "$agents_file" >"$tmp"
        mv "$tmp" "$agents_file"
        printf '{"result":{"ok":true}}\n'
        ;;
      *)
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  *)
    printf '{"result":{"ok":true}}\n'
    ;;
esac
"#;
        let path = self.bin_dir.join("herdr");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn install_mock_hc(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
terms_file="$state/hc_terms.json"

case "${1:-}" in
  connect)
    cat >/dev/null
    jq -c '{jsonrpc:"2.0", id:1, result:{terminals:.}}' "$terms_file"
    ;;
  ls)
    cat "$terms_file"
    ;;
  get)
    addr=$2
    out=$(jq -c --arg a "$addr" '[.[] | select(.address == $a)][0] // empty' "$terms_file")
    if [ -z "$out" ]; then
      printf '{"error":{"kind":"not_found","message":"no terminal %s"}}\n' "$addr" >&2
      exit 1
    fi
    printf '%s\n' "$out"
    ;;
  wait)
    printf '{"ok":true}\n'
    ;;
  read)
    printf 'ready\n'
    ;;
  label)
    addr=$2; shift 2
    jq -cn --arg a "$addr" --arg l "$*" '{address:$a, labels:$l}' >>"$state/hc_labels.jsonl"
    tmp=$(mktemp)
    cp "$terms_file" "$tmp"
    for kv in "$@"; do
      k="${kv%%=*}"
      v="${kv#*=}"
      tmp2=$(mktemp)
      jq --arg a "$addr" --arg k "$k" --arg v "$v" \
        'map(if .address == $a then .labels[$k] = $v else . end)' "$tmp" >"$tmp2"
      mv "$tmp2" "$tmp"
    done
    mv "$tmp" "$terms_file"
    printf '{"ok":true}\n'
    ;;
  send)
    addr=$2; shift 2
    text=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --json|--wait|--submit) shift ;;
        --*) shift ;;
        *) text="$1"; shift ;;
      esac
    done
    jq -cn --arg a "$addr" --arg t "$text" '{address:$a, text:$t}' >>"$state/hc_deliveries.jsonl"
    tmp=$(mktemp)
    jq --arg a "$addr" 'map(if .address == $a then .turn = ((.turn // 1) + 1) else . end)' "$terms_file" >"$tmp"
    mv "$tmp" "$terms_file"
    printf '{"started":true,"status":"idle","turn":2}\n'
    ;;
  run)
    shift
    name="agent"
    cwd="/tmp"
    no_parent="false"
    labels_short=""
    labels_role=""
    prog="codex"
    prog_args=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --no-parent) no_parent="true"; shift ;;
        --name) name="$2"; shift 2 ;;
        --cwd) cwd="$2"; shift 2 ;;
        --label)
          kv="$2"
          case "$kv" in
            patmat.short=*) labels_short="${kv#patmat.short=}" ;;
            patmat.role=*) labels_role="${kv#patmat.role=}" ;;
          esac
          shift 2
          ;;
        --)
          shift
          prog="${1:-codex}"
          shift || true
          prog_args=("$@")
          break
          ;;
        *) shift ;;
      esac
    done
    seq_file="$state/next_hc_seq"
    seq=$(cat "$seq_file" 2>/dev/null || echo 10)
    next=$((seq + 1))
    echo "$next" >"$seq_file"
    addr="t${seq}"
    pid=$((42000 + seq))
    parent_env="${HC_TERMINAL_ID:-}"
    if [ "$no_parent" = "true" ]; then
      parent_val="null"
    elif [ -n "$parent_env" ]; then
      parent_val=$(jq -cn --arg p "$parent_env" '$p')
    else
      parent_val="null"
    fi
    args_json=$(printf '%s\n' "${prog_args[@]:-}" | jq -R . | jq -s 'map(select(length > 0))')
    jq -cn --arg a "$addr" --arg n "$name" --arg p "$prog" --arg c "$cwd" --arg np "$no_parent" --arg pe "$parent_env" --argjson args "$args_json" \
      '{address:$a, name:$n, program:$p, cwd:$c, no_parent:($np=="true"), hc_terminal_id_env:$pe, args:$args}' >>"$state/hc_starts.jsonl"
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg p "$prog" --arg c "$cwd" --arg sh "$labels_short" --arg ro "$labels_role" \
       --argjson pid "$pid" --argjson par "$parent_val" \
      '. += [{
        address: $a,
        name: $n,
        state: "live",
        reported: true,
        parent: $par,
        turn: 1,
        pid: $pid,
        created_ms: (1700000000000 + $pid),
        cwd: $c,
        foreground: {name: $p, cwd: $c},
        status: {app: $p, state: "idle"},
        labels: ({"patmat.name": $n}
          | (if $sh != "" then .["patmat.short"] = $sh else . end)
          | (if $ro != "" then .["patmat.role"] = $ro else . end))
      }]' "$terms_file" >"$tmp"
    mv "$tmp" "$terms_file"
    printf '{"address":"%s"}\n' "$addr"
    ;;
  kill|rm)
    addr=$2
    tmp=$(mktemp)
    jq --arg a "$addr" 'map(select(.address != $a))' "$terms_file" >"$tmp"
    mv "$tmp" "$terms_file"
    printf '{"ok":true}\n'
    ;;
  *)
    printf '{"ok":true}\n'
    ;;
esac
"#;
        let path = self.bin_dir.join("hc");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn base_cmd(&self) -> Command {
        let mut cmd = Command::new(self.patmat_bin());
        cmd.env_clear()
            .env("PATH", self.path_env())
            .env("HOME", &self.home_dir)
            .env("CODEX_HOME", &self.codex_home)
            .env("XDG_STATE_HOME", &self.state_dir)
            .env("XDG_CONFIG_HOME", &self.config_dir)
            .env("PATMAT_CONFIG_DIR", &self.config_dir)
            .env("PATMAT_STATE_DIR", &self.state_dir)
            .env("PATMAT_SOCKET", &self.socket_path)
            .env("PATMAT_TEST_MODE", "1")
            .env("MOCK_STATE", &self.mock_state)
            .env("HC_TERMINAL_SOCKET", &self.hc_sock)
            .env("HC_SOCKET", &self.hc_sock);
        cmd
    }

    fn run_cli(
        &self,
        args: &[&str],
        extra_env: &[(&str, &str)],
        stdin_body: Option<&str>,
    ) -> Output {
        let mut cmd = self.base_cmd();
        cmd.args(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(body) = stdin_body {
            cmd.stdin(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(body.as_bytes())
                .unwrap();
            child.wait_with_output().unwrap()
        } else {
            cmd.stdin(Stdio::null());
            cmd.output().unwrap()
        }
    }

    fn alpha_env(&self) -> Vec<(&str, &str)> {
        vec![
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("HERDR_SOCKET_PATH", &self.herdr_main_sock),
        ]
    }

    fn peer_env(&self) -> Vec<(&str, &str)> {
        vec![
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p2"),
            ("HERDR_SOCKET_PATH", &self.herdr_main_sock),
        ]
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

    fn setup_claude_and_deepseek(&self, ds_full: bool) {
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
        self.pair_desktop("claude-desktop", &claude_app, true);
        self.pair_desktop("deepseek-desktop", &ds_app, ds_full);
    }

    fn pair_desktop(&self, client_id: &str, app_path: &Path, full: bool) {
        let app_s = app_path.display().to_string();
        let mut args = vec!["manage", "pair", client_id, "--app", &app_s, "--json"];
        if full {
            args.extend(["--scope", "full"]);
        }
        let out = self.run_cli(&args, &[], None);
        assert!(
            out.status.success(),
            "pair {client_id} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn spawn_manage_mcp(&self, client_id: &str) -> McpHandle {
        let mut cmd = self.base_cmd();
        cmd.args(["mcp", "--manage", "--client", client_id])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        McpHandle {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn open_store(&self) -> Store {
        Store::open(&self.state_dir, 1_700_000_000_000).unwrap()
    }

    fn codex_rollout_path(&self, sid: &str) -> PathBuf {
        self.codex_home
            .join("sessions/2026/12/18")
            .join(format!("rollout-2026-12-18T00-00-00-{sid}.jsonl"))
    }

    fn append_codex_rollout_lines(&self, sid: &str, lines: &[Value]) {
        let path = self.codex_rollout_path(sid);
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap();
        for line in lines {
            writeln!(f, "{}", line).unwrap();
        }
        f.flush().unwrap();
    }

    fn write_config(&self, toml: &str) {
        fs::create_dir_all(&self.config_dir).unwrap();
        fs::write(self.config_dir.join("config.toml"), toml).unwrap();
    }

    fn read_jsonl(&self, file_name: &str) -> Vec<Value> {
        let path = self.mock_state.join(file_name);
        if !path.exists() {
            return Vec::new();
        }
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

impl Drop for Issue36Sandbox {
    fn drop(&mut self) {
        let _ = self.run_cli(&["daemon", "stop"], &[], None);
    }
}

struct McpHandle {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
}

impl McpHandle {
    fn send(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{}", msg).unwrap();
        stdin.flush().unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF reading MCP response");
        serde_json::from_str(line.trim()).unwrap()
    }

    fn initialize(&mut self) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}
            }
        }));
        let r = self.recv();
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        r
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

    fn call_tool(&mut self, id: u64, name: &str, args: Value) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": args}
        }));
        self.recv()
    }

    fn close(mut self) {
        self.stdin.take();
        let _ = self.child.wait();
    }

    fn kill_immediately(mut self) {
        self.stdin.take();
        let _ = self.child.kill();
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

// ---------------------------------------------------------------------------
// AC1: Independent Main Agent launch across herdr & hc, MCP & CLI, presets,
// scope & ambiguous-origin gating, dsh exit 12, zero sub-agent quota impact
// ---------------------------------------------------------------------------

#[test]
fn ac1_start_agent_independent_main_on_herdr_and_hc_via_mcp_and_cli() {
    let sb = Issue36Sandbox::new(true);
    sb.write_config(&format!(
        r#"
[main]
model = "o3"

[main.presets.backend]
kind = "codex"
role = "backend lead"
cwd = "{}"
name = "Backend"
args = ["--search"]

[main.presets.backend.after_start]
mode = "first_prompt_prefix"
text = "Always cite file paths."
"#,
        sb.project_beta.display()
    ));

    sb.setup_claude_and_deepseek(false);

    // 1. LegacyBasic desktop MCP sees ONLY 3 tools and rejects `start_agent` & `rename_agent`.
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
        ds_legacy.call_tool(
            3,
            "start_agent",
            json!({"host":"herdr","session":"work","cwd":sb.project_alpha.display().to_string(),"kind":"codex"})
        )["error"]["code"],
        -32602
    );
    assert_eq!(
        ds_legacy.call_tool(
            4,
            "rename_agent",
            json!({"to":"herdr/main/alpha@w1:p1","full_name":"alpha2"})
        )["error"]["code"],
        -32602
    );
    ds_legacy.close();

    // 2. Full desktop MCP exposes all 13 implemented Phase 3 management tools.
    let mut claude = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude.initialize();
    let full_names: Vec<String> = claude.tools_list(2)["result"]["tools"]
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
    // Unknown tool stays strictly `-32602`.
    assert_eq!(
        claude.call_tool(99, "nonexistent_tool", json!({}))["error"]["code"],
        -32602,
        "unknown tool must return -32602"
    );

    // 3. Multi-session herdr without `session` MUST fail closed (`ambiguous_target`).
    let ambig = claude.call_tool(
        10,
        "start_agent",
        json!({
            "host": "herdr",
            "cwd": sb.project_alpha.display().to_string(),
            "kind": "claude",
            "full_name": "ambig-a",
            "no_prompt": true
        }),
    );
    assert_eq!(ambig["result"]["isError"], true);
    assert_eq!(
        ambig["result"]["structuredContent"]["error"]["code"],
        "ambiguous_target"
    );

    // 4. Sub-agent presets (`review`, `implement`) MUST be rejected by `start_agent`.
    let sub_preset_err = claude.call_tool(
        11,
        "start_agent",
        json!({
            "host": "herdr",
            "session": "work",
            "cwd": sb.project_alpha.display().to_string(),
            "preset": "review",
            "no_prompt": true
        }),
    );
    assert_eq!(sub_preset_err["result"]["isError"], true);
    assert_eq!(
        sub_preset_err["result"]["structuredContent"]["error"]["code"],
        "invalid_argument"
    );

    // 5. `dsh` as a host MUST still return `client_unsupported` (exit 12; `herdr` and `hc` are
    //    hosts while `kind: "dsh"` runs formally via ACP in `grok_dsh_acp_integration.rs`).
    let dsh_host = claude.call_tool(
        12,
        "start_agent",
        json!({
            "host": "dsh",
            "cwd": sb.project_alpha.display().to_string(),
            "kind": "codex",
            "no_prompt": true
        }),
    );
    assert_eq!(dsh_host["result"]["isError"], true);
    assert_eq!(
        dsh_host["result"]["structuredContent"]["error"]["code"],
        "client_unsupported"
    );
    assert_eq!(
        dsh_host["result"]["structuredContent"]["error"]["exit_code"],
        12
    );

    // 6. Launch independent Main Agent on `herdr` session `work` using Main Agent preset `backend`
    //    AND a first prompt via Full MCP!
    let start_herdr = claude.call_tool(
        14,
        "start_agent",
        json!({
            "host": "herdr",
            "session": "work",
            "preset": "backend",
            "full_name": "be-main",
            "prompt": "Audit API handlers",
            "subject": "API audit"
        }),
    );
    assert_ne!(start_herdr["result"]["isError"], true, "got {start_herdr}");
    let hd = &start_herdr["result"]["structuredContent"]["data"];
    assert_eq!(hd["host"], "herdr");
    assert_eq!(hd["session_name"], "work");
    assert_eq!(hd["full_name"], "be-main");
    assert_eq!(hd["display_name"], "Backend");
    assert_eq!(hd["kind"], "codex");
    assert_eq!(hd["cwd"], sb.project_beta.display().to_string());
    assert_eq!(hd["agent_role"], "main");
    assert!(hd["parent_instance_id"].is_null());
    assert_eq!(hd["stage"], "first_prompt_delivered");
    assert!(hd["failure_stage"].is_null());
    assert!(hd["operation_id"].as_str().unwrap().starts_with("op_"));
    assert!(hd["instance_id"].as_str().unwrap().starts_with("i_"));
    assert!(hd["initial_ask_id"].as_str().unwrap().starts_with("mgr-"));
    assert_eq!(hd["after_start"]["mode"], "first_prompt_prefix");
    assert_eq!(hd["after_start"]["state"], "confirmed");

    // Verify `herdr` received NO `--token parent=...` and received preset `--search`!
    let meta_rows = sb.read_jsonl("herdr_meta.jsonl");
    assert!(
        meta_rows
            .iter()
            .all(|r| !r["args"].as_str().unwrap().contains("parent=")),
        "independent Main Agent must NEVER project parent=... token: {meta_rows:?}"
    );
    let starts = sb.read_jsonl("herdr_starts.jsonl");
    assert_eq!(starts.len(), 1);
    assert_eq!(starts[0]["session"], "work");
    assert!(
        starts[0]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "--search"),
        "preset args must propagate: {:?}",
        starts[0]["args"]
    );
    // Verify `first_prompt_prefix` was prepended to the delivered first prompt!
    let delivs = sb.read_jsonl("deliveries.jsonl");
    assert_eq!(delivs.len(), 1);
    assert!(
        delivs[0]["text"]
            .as_str()
            .unwrap()
            .contains("Always cite file paths."),
        "first_prompt_prefix must apply to Main Agent first prompt"
    );
    assert!(
        delivs[0]["text"]
            .as_str()
            .unwrap()
            .contains("Audit API handlers")
    );

    // 7. Launch independent Main Agent on `hc` via Explicit Management CLI (`patmat manage start`)!
    let hc_out = sb.run_cli(
        &[
            "manage",
            "start",
            "--host",
            "hc",
            "--cwd",
            &sb.project_alpha.display().to_string(),
            "claude",
            "--full-name",
            "hc-worker-main",
            "--name",
            "HcMain",
            "--role",
            "frontend lead",
            "--no-prompt",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        hc_out.status.success(),
        "manage start on hc failed: stdout={} stderr={}",
        String::from_utf8_lossy(&hc_out.stdout),
        String::from_utf8_lossy(&hc_out.stderr)
    );
    let hc_doc: Value = serde_json::from_slice(&hc_out.stdout).unwrap();
    assert_eq!(hc_doc["ok"], true);
    let hc_data = &hc_doc["data"];
    assert_eq!(hc_data["host"], "hc");
    assert_eq!(hc_data["full_name"], "hc-worker-main");
    assert_eq!(hc_data["agent_role"], "main");
    assert!(hc_data["parent_instance_id"].is_null());
    assert_eq!(hc_data["stage"], "started");
    assert!(hc_data["initial_ask_id"].is_null());

    // Verify mock `hc` received `--no-parent` AND empty `HC_TERMINAL_ID`!
    let hc_starts = sb.read_jsonl("hc_starts.jsonl");
    assert_eq!(hc_starts.len(), 1);
    assert_eq!(hc_starts[0]["no_parent"], true);
    assert_eq!(hc_starts[0]["hc_terminal_id_env"], "");

    // 8. Verify launched Main Agent on `herdr` (`be-main` in `work`) can spawn its OWN sub-agent
    //    (proving it is a first-class Main Agent, NOT a depth-1 sub-agent)!
    let be_pane = hd["pane_id"].as_str().unwrap();
    let be_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", be_pane),
        ("HERDR_SOCKET_PATH", sb.herdr_work_sock.as_str()),
    ];
    let spawn_child = sb.run_cli(
        &[
            "spawn",
            "claude",
            "--full-name",
            "be-sub",
            "--no-prompt",
            "--json",
        ],
        &be_env,
        None,
    );
    assert!(
        spawn_child.status.success(),
        "independent Main Agent must be able to spawn its own sub-agent: stdout={} stderr={}",
        String::from_utf8_lossy(&spawn_child.stdout),
        String::from_utf8_lossy(&spawn_child.stderr)
    );

    // 9. Ambiguous-provenance desktop (`deepseek-desktop` upgraded to `Full`) requires local user
    //    confirmation for `start_agent` (`deny` -> `auth_denied` with 0 new starts; `approve` -> ok).
    let upg = sb.run_cli(
        &["manage", "upgrade", "deepseek-desktop", "--json"],
        &[],
        None,
    );
    assert!(upg.status.success());
    fs::write(
        sb.state_dir.join("test_sensitive_auth_policy.json"),
        json!({"mode": "deny"}).to_string(),
    )
    .unwrap();
    let mut ds_full = sb.spawn_manage_mcp("deepseek-desktop");
    let _ = ds_full.initialize();
    let denied = ds_full.call_tool(
        20,
        "start_agent",
        json!({
            "host": "hc",
            "cwd": sb.project_alpha.display().to_string(),
            "kind": "claude",
            "full_name": "should-not-start",
            "no_prompt": true
        }),
    );
    assert_eq!(denied["result"]["isError"], true);
    assert_eq!(
        denied["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    assert_eq!(sb.read_jsonl("hc_starts.jsonl").len(), 1);
    ds_full.close();
    claude.close();

    // Verify ZERO `spawn_relations` for the independently launched Main Agents in SQLite!
    {
        let store = sb.open_store();
        let inst_id = hd["instance_id"].as_str().unwrap();
        let sess_id = hd["session_id"].as_str().unwrap();
        let pane_id = hd["pane_id"].as_str().unwrap();
        assert!(
            !store
                .is_sub_agent_instance(inst_id, sess_id, pane_id)
                .unwrap()
        );
        assert!(store.get_active_spawn_relation(inst_id).unwrap().is_none());
        let hc_inst_id = hc_data["instance_id"].as_str().unwrap();
        assert!(
            store
                .get_active_spawn_relation(hc_inst_id)
                .unwrap()
                .is_none()
        );
    }
}

// ---------------------------------------------------------------------------
// AC2: Stage separation, recoverable instance when first prompt fails, and
//      unknown ack NEVER auto-re-dispatches
// ---------------------------------------------------------------------------

#[test]
fn ac2_start_agent_failure_stage_recovery_and_unknown_ack_never_redispatches() {
    let sb = Issue36Sandbox::new(false);
    sb.setup_claude_and_deepseek(false);
    let mut claude = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude.initialize();

    // Case A: Start succeeds, first prompt definitively fails (`invalid_params`) ->
    // returns operation_id, full recoverable instance identity, stage=first_prompt_failed,
    // failure_stage=first_prompt, and original instance remains usable!
    fs::write(sb.mock_state.join("prompt_fail_new.mode"), "reject").unwrap();
    let failed_res = claude.call_tool(
        10,
        "start_agent",
        json!({
            "host": "herdr",
            "session": "main",
            "cwd": sb.project_alpha.display().to_string(),
            "kind": "claude",
            "full_name": "recov-main",
            "prompt": "Run first check"
        }),
    );
    assert_eq!(failed_res["result"]["isError"], true);
    let sc = &failed_res["result"]["structuredContent"];
    assert_eq!(sc["data"]["stage"], "first_prompt_failed");
    assert_eq!(sc["data"]["failure_stage"], "first_prompt");
    assert_eq!(sc["data"]["full_name"], "recov-main");
    assert_eq!(sc["data"]["agent_role"], "main");
    assert!(
        sc["data"]["operation_id"]
            .as_str()
            .unwrap()
            .starts_with("op_")
    );
    let recov_id = sc["data"]["instance_id"].as_str().unwrap().to_string();
    assert!(recov_id.starts_with("i_"));
    assert_eq!(sc["error"]["code"], "delivery_failed");

    // Clear failure mode -> original instance is STILL live in `list_agents` and accepts `send_message`!
    fs::remove_file(sb.mock_state.join("prompt_fail_new.mode")).unwrap();
    let list_res = claude.call_tool(11, "list_agents", json!({}));
    let agents = list_res["result"]["structuredContent"]["data"]["agents"]
        .as_array()
        .unwrap();
    assert!(
        agents.iter().any(|a| a["instance_id"] == recov_id
            && a["name"] == "recov-main"
            && a["agent_role"] == "main"),
        "launched Main Agent must stay live & discoverable after first-prompt failure: {agents:?}"
    );
    let resend_ok = claude.call_tool(
        12,
        "send_message",
        json!({
            "to": format!("instance:{recov_id}"),
            "body": "Explicit follow-up to recovered Main Agent"
        }),
    );
    assert_ne!(resend_ok["result"]["isError"], true, "got {resend_ok}");

    // Case B: Start succeeds, first prompt returns unknown ack (`transport_lost`) ->
    // returns stage=first_prompt_unknown, retry_safe=false, pauses target queue, and NEVER
    // auto-re-dispatches (delivery count stays strictly 1)!
    let prev_delivs = sb.read_jsonl("deliveries.jsonl").len();
    fs::write(sb.mock_state.join("prompt_fail_new.mode"), "unknown").unwrap();
    let unk_res = claude.call_tool(
        13,
        "start_agent",
        json!({
            "host": "herdr",
            "session": "main",
            "cwd": sb.project_alpha.display().to_string(),
            "kind": "claude",
            "full_name": "unk-main",
            "prompt": "Sensitive one-shot instruction"
        }),
    );
    assert_eq!(unk_res["result"]["isError"], true);
    let usc = &unk_res["result"]["structuredContent"];
    assert_eq!(usc["data"]["stage"], "first_prompt_unknown");
    assert_eq!(usc["data"]["failure_stage"], "first_prompt");
    assert_eq!(usc["data"]["initial_delivery"], "unknown");
    assert_eq!(usc["data"]["initial_queue_state"], "delivery_unknown");
    assert_eq!(usc["error"]["code"], "delivery_unknown");
    assert_eq!(usc["error"]["retry_safe"], false);
    let unk_inst_id = usc["data"]["instance_id"].as_str().unwrap().to_string();

    // Clear fault and wait > 1s across multiple daemon background queue ticks ->
    // delivery count for `unk-main` MUST stay strictly 1 (ZERO auto-re-dispatch)!
    fs::remove_file(sb.mock_state.join("prompt_fail_new.mode")).unwrap();
    thread::sleep(Duration::from_millis(800));
    let after_delivs = sb.read_jsonl("deliveries.jsonl");
    assert_eq!(
        after_delivs.len(),
        prev_delivs + 1,
        "delivery_unknown MUST NEVER auto-re-dispatch: {after_delivs:?}"
    );
    {
        let store = sb.open_store();
        let tqs = store.get_target_queue_state(&unk_inst_id).unwrap().unwrap();
        assert_eq!(tqs.paused_reason.as_deref(), Some("delivery_unknown"));
    }
    claude.close();
}

// ---------------------------------------------------------------------------
// AC3: Closing initiating client does NOT terminate new Main Agent (both
//      start-only & with-first-prompt), input protection, and original result recovery
// ---------------------------------------------------------------------------

#[test]
fn ac3_closing_initiator_preserves_main_agent_with_input_protection_and_result_recovery() {
    let sb = Issue36Sandbox::new(false);
    sb.setup_claude_and_deepseek(false);

    // Prepare Codex rollout file baseline BEFORE launch so auto-result matches cleanly!
    sb.append_codex_rollout_lines(
        NEW_MAIN_CODEX_SID,
        &[json!({
            "type": "session_meta",
            "payload": {"id": NEW_MAIN_CODEX_SID, "cwd": sb.project_alpha.display().to_string()}
        })],
    );

    // Path 1: Start-only launch via MCP, close MCP client immediately -> Main Agent stays alive!
    let mut mcp1 = sb.spawn_manage_mcp("claude-desktop");
    let _ = mcp1.initialize();
    let start_only = mcp1.call_tool(
        2,
        "start_agent",
        json!({
            "host": "herdr",
            "session": "main",
            "cwd": sb.project_alpha.display().to_string(),
            "kind": "claude",
            "full_name": "survive-only",
            "no_prompt": true
        }),
    );
    assert_ne!(start_only["result"]["isError"], true, "got {start_only}");
    let survive_only_id = start_only["result"]["structuredContent"]["data"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let survive_only_op = start_only["result"]["structuredContent"]["data"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();
    mcp1.kill_immediately();

    // Path 2: With-first-prompt launch under active input protection (non-empty user draft on
    //         screen) -> queues safely with 0 premature sends -> close initiating client ->
    //         clear draft -> background worker delivers -> Codex produces final answer ->
    //         reconnected initiator queries original result by BOTH ask_id and operation_id!
    fs::write(
        sb.mock_state.join("new_agent_screen.txt"),
        "\u{1b}[1m›\u{1b}[0m draft text user is typing\n  ? for shortcuts\n",
    )
    .unwrap();
    fs::write(sb.mock_state.join("new_codex_sid"), NEW_MAIN_CODEX_SID).unwrap();

    let mut mcp2 = sb.spawn_manage_mcp("claude-desktop");
    let _ = mcp2.initialize();
    let queued_start = mcp2.call_tool(
        2,
        "start_agent",
        json!({
            "host": "herdr",
            "session": "main",
            "cwd": sb.project_alpha.display().to_string(),
            "kind": "codex",
            "full_name": "survive-prompt",
            "prompt": "Summarize architecture invariants",
            "subject": "Architecture summary"
        }),
    );
    assert_ne!(
        queued_start["result"]["isError"], true,
        "got {queued_start}"
    );
    let qd = &queued_start["result"]["structuredContent"]["data"];
    assert_eq!(qd["stage"], "first_prompt_queued");
    assert_eq!(qd["initial_delivery"], "queued");
    assert_eq!(qd["initial_defer_reason"], "input_not_empty");
    let survive_prompt_id = qd["instance_id"].as_str().unwrap().to_string();
    let survive_prompt_pane = qd["pane_id"].as_str().unwrap().to_string();
    let start_op_id = qd["operation_id"].as_str().unwrap().to_string();
    let ask_id = qd["initial_ask_id"].as_str().unwrap().to_string();

    // Input protection MUST have prevented premature delivery!
    assert!(
        sb.read_jsonl("deliveries.jsonl").is_empty(),
        "input protection must block premature first-prompt send while draft is present"
    );

    // Close the initiating MCP client completely!
    mcp2.kill_immediately();

    // Clear the user's draft on the new Main Agent's screen so background queue worker delivers!
    fs::remove_file(sb.mock_state.join("new_agent_screen.txt")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    let delivered_text = loop {
        let rows = sb.read_jsonl("deliveries.jsonl");
        if let Some(row) = rows.into_iter().find(|r| r["pane"] == survive_prompt_pane) {
            break row["text"].as_str().unwrap().to_string();
        }
        assert!(
            Instant::now() < deadline,
            "daemon background queue worker should deliver queued first prompt after draft cleared"
        );
        thread::sleep(Duration::from_millis(50));
    };
    assert!(delivered_text.contains("Summarize architecture invariants"));
    assert!(delivered_text.contains(&ask_id));

    // Extract the rendered marker line (`[pat&mat ... id=...]`) to match Codex rollout JSONL!
    let marker_line = delivered_text
        .lines()
        .find(|l| l.contains(&ask_id))
        .unwrap()
        .to_string();
    sb.append_codex_rollout_lines(
        NEW_MAIN_CODEX_SID,
        &[
            json!({
                "timestamp": "2026-12-18T00:01:00.000Z",
                "type": "event_msg",
                "payload": {"type": "task_started", "turn_id": "turn-1"}
            }),
            json!({
                "timestamp": "2026-12-18T00:01:01.000Z",
                "type": "event_msg",
                "payload": {"type": "user_message", "message": marker_line}
            }),
            json!({
                "timestamp": "2026-12-18T00:01:02.000Z",
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "turn-1",
                    "last_agent_message": "All architecture invariants verified cleanly."
                }
            }),
        ],
    );

    // Reconnect as original initiator (`claude-desktop`) and verify:
    // 1. BOTH launched Main Agents (`survive-only` AND `survive-prompt`) are still live!
    // 2. Original result is recoverable by BOTH `id = ask_id` AND `operation_id = start_op_id`!
    // 3. `get_result(operation_id = survive_only_op)` explains start-only cleanly!
    let mut mcp3 = sb.spawn_manage_mcp("claude-desktop");
    let _ = mcp3.initialize();

    let agents = mcp3.call_tool(2, "list_agents", json!({}))["result"]["structuredContent"]["data"]
        ["agents"]
        .as_array()
        .unwrap()
        .clone();
    assert!(agents.iter().any(|a| a["instance_id"] == survive_only_id));
    assert!(agents.iter().any(|a| a["instance_id"] == survive_prompt_id));

    let by_ask = mcp3.call_tool(3, "get_result", json!({"id": ask_id, "wait_seconds": 5}));
    assert_ne!(by_ask["result"]["isError"], true, "got {by_ask}");
    assert_eq!(
        by_ask["result"]["structuredContent"]["data"]["auto_result"]["body"],
        "All architecture invariants verified cleanly."
    );
    assert_eq!(
        by_ask["result"]["structuredContent"]["data"]["result_source"],
        "auto_transcript"
    );

    let by_op = mcp3.call_tool(
        4,
        "get_result",
        json!({"operation_id": start_op_id, "wait_seconds": 0}),
    );
    assert_ne!(by_op["result"]["isError"], true, "got {by_op}");
    assert_eq!(by_op["result"]["structuredContent"]["data"]["id"], ask_id);
    assert_eq!(
        by_op["result"]["structuredContent"]["data"]["auto_result"]["body"],
        "All architecture invariants verified cleanly."
    );

    let tasks = mcp3.call_tool(5, "list_tasks", json!({"agent": "survive-prompt"}));
    assert_ne!(tasks["result"]["isError"], true);
    let task_list = tasks["result"]["structuredContent"]["data"]["tasks"]
        .as_array()
        .unwrap();
    assert!(task_list.iter().any(|t| t["id"] == ask_id));

    let start_only_lookup = mcp3.call_tool(
        6,
        "get_result",
        json!({"operation_id": survive_only_op, "wait_seconds": 0}),
    );
    assert_eq!(start_only_lookup["result"]["isError"], true);
    assert_eq!(
        start_only_lookup["result"]["structuredContent"]["error"]["code"],
        "unknown_id"
    );
    mcp3.close();
}

// ---------------------------------------------------------------------------
// AC4: Safe Main-Agent-only rename preserving sub-agents, pending queue, open
//      asks, IDs & reply paths; rejecting sub-agent / impostor / stale;
//      never mutating long-term cards
// ---------------------------------------------------------------------------

#[test]
fn ac4_rename_agent_preserves_state_rejects_invalid_targets_and_keeps_long_term_cards_explicit() {
    let sb = Issue36Sandbox::new(false);
    sb.setup_claude_and_deepseek(false);

    let alpha_env = sb.alpha_env();
    let peer_env = sb.peer_env();

    // 1. Save an explicit long-term card for `alpha` (`patmat card --remember`).
    let card_out = sb.run_cli(
        &[
            "card",
            "--full-name",
            "alpha",
            "--name",
            "Alpha",
            "--role",
            "lead",
            "--remember",
            "--json",
        ],
        &alpha_env,
        None,
    );
    assert!(
        card_out.status.success(),
        "card --remember failed: stdout={} stderr={}",
        String::from_utf8_lossy(&card_out.stdout),
        String::from_utf8_lossy(&card_out.stderr)
    );
    let initial_ltc_rows: Vec<(String, Option<String>)> = {
        let store = sb.open_store();
        store
            .list_long_term_cards()
            .unwrap()
            .into_iter()
            .map(|c| (c.full_name, c.short))
            .collect()
    };
    assert_eq!(
        initial_ltc_rows,
        vec![("alpha".to_string(), Some("Alpha".to_string()))]
    );

    // 2. `alpha` spawns a sub-agent `alpha-sub` (parent-child relation).
    let spawn_out = sb.run_cli(
        &[
            "spawn",
            "claude",
            "--full-name",
            "alpha-sub",
            "--no-prompt",
            "--json",
        ],
        &alpha_env,
        None,
    );
    assert!(
        spawn_out.status.success(),
        "spawn failed: stdout={} stderr={}",
        String::from_utf8_lossy(&spawn_out.stdout),
        String::from_utf8_lossy(&spawn_out.stderr)
    );
    let spawn_doc: Value = serde_json::from_slice(&spawn_out.stdout).unwrap();
    let alpha_inst_id = spawn_doc["data"]["parent_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_inst_id = spawn_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Create TWO open asks involving `alpha`:
    //    (a) `peer` asks `alpha` (delivered open ask -> `alpha` is recipient).
    //    (b) `alpha` asks `peer` (delivered open ask -> `alpha` is requester).
    let ask_to_alpha_out = sb.run_cli(
        &["ask", "alpha", "-s", "ToAlpha", "--json"],
        &peer_env,
        Some("Please review before rename"),
    );
    assert!(ask_to_alpha_out.status.success());
    let ask_to_alpha_id =
        serde_json::from_slice::<Value>(&ask_to_alpha_out.stdout).unwrap()["data"]["id"]
            .as_str()
            .unwrap()
            .to_string();

    let ask_from_alpha_out = sb.run_cli(
        &["ask", "peer", "-s", "FromAlpha", "--json"],
        &alpha_env,
        Some("Question from alpha before rename"),
    );
    assert!(ask_from_alpha_out.status.success());
    let ask_from_alpha_id =
        serde_json::from_slice::<Value>(&ask_from_alpha_out.stdout).unwrap()["data"]["id"]
            .as_str()
            .unwrap()
            .to_string();

    // 4. Create a PENDING `delivery_queue` item targeting `alpha` (held back by input draft!).
    fs::write(
        sb.mock_state.join("screen_w1_p1.txt"),
        "\u{1b}[1m›\u{1b}[0m unfinished human draft\n  ? for shortcuts\n",
    )
    .unwrap();
    let queued_to_alpha_out = sb.run_cli(
        &["ask", "alpha", "-s", "QueuedDuringRename", "--json"],
        &peer_env,
        Some("Queued task that must survive rename"),
    );
    assert!(queued_to_alpha_out.status.success());
    let queued_ask_doc: Value = serde_json::from_slice(&queued_to_alpha_out.stdout).unwrap();
    let queued_ask_id = queued_ask_doc["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(queued_ask_doc["data"]["delivery"], "queued");
    assert_eq!(queued_ask_doc["data"]["defer_reason"], "input_not_empty");

    // 5. Open Full MCP (`claude-desktop`) and verify ALL rejection guards BEFORE valid rename:
    let mut claude = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude.initialize();

    // (a) Reject sub-agent rename -> `not_authorized`!
    let sub_rename = claude.call_tool(
        10,
        "rename_agent",
        json!({
            "to": format!("instance:{child_inst_id}"),
            "full_name": "renamed-sub"
        }),
    );
    assert_eq!(sub_rename["result"]["isError"], true);
    assert_eq!(
        sub_rename["result"]["structuredContent"]["error"]["code"],
        "not_authorized"
    );

    // (b) Reject same-name impostor / live peer collision (`alpha` -> `peer`) -> `operation_conflict`!
    let conflict_rename = claude.call_tool(
        11,
        "rename_agent",
        json!({
            "to": format!("instance:{alpha_inst_id}"),
            "full_name": "peer"
        }),
    );
    assert_eq!(conflict_rename["result"]["isError"], true);
    assert_eq!(
        conflict_rename["result"]["structuredContent"]["error"]["code"],
        "operation_conflict"
    );

    // (c) Reject `hc` reserved name `t1` -> `invalid_argument`!
    let hc_reserved = claude.call_tool(
        12,
        "rename_agent",
        json!({
            "to": "hc/app/hc-lead@t1",
            "full_name": "t1"
        }),
    );
    assert_eq!(hc_reserved["result"]["isError"], true);
    assert_eq!(
        hc_reserved["result"]["structuredContent"]["error"]["code"],
        "invalid_argument"
    );

    // 6. Perform valid safe rename of Main Agent `alpha` -> `alpha-v2` (short `AlphaV2`)!
    let rename_ok = claude.call_tool(
        13,
        "rename_agent",
        json!({
            "to": format!("instance:{alpha_inst_id}"),
            "full_name": "alpha-v2",
            "name": "AlphaV2"
        }),
    );
    assert_ne!(rename_ok["result"]["isError"], true, "got {rename_ok}");
    let rd = &rename_ok["result"]["structuredContent"]["data"];
    assert_eq!(rd["instance_id"], alpha_inst_id);
    assert_eq!(rd["pane_id"], "w1:p1");
    assert_eq!(rd["previous_name"], "alpha");
    assert_eq!(rd["full_name"], "alpha-v2");
    assert_eq!(rd["short"], "AlphaV2");
    assert_eq!(rd["address"], "herdr/main/alpha-v2@w1:p1");
    assert_eq!(rd["role"], "lead");
    assert_eq!(rd["preserved_child_count"], 1);
    assert_eq!(rd["preserved_pending_queue_count"], 1);
    assert!(rd["preserved_open_ask_count"].as_u64().unwrap() >= 3);
    assert_eq!(rd["long_term_card_modified"], false);

    // (d) Reject stale qualified selector `herdr/main/alpha@w1:p1` now that `w1:p1` is `alpha-v2`!
    let stale_q = claude.call_tool(
        14,
        "rename_agent",
        json!({
            "to": "herdr/main/alpha@w1:p1",
            "full_name": "alpha-v3"
        }),
    );
    assert_eq!(stale_q["result"]["isError"], true);
    assert_eq!(
        stale_q["result"]["structuredContent"]["error"]["code"],
        "stale_instance"
    );

    // 7. Verify `list_agents` reflects new name & preserved parent-child linkage with identical IDs!
    let listed = claude.call_tool(15, "list_agents", json!({}))["result"]["structuredContent"]
        ["data"]["agents"]
        .as_array()
        .unwrap()
        .clone();
    let renamed_entry = listed
        .iter()
        .find(|a| a["instance_id"] == alpha_inst_id)
        .unwrap();
    assert_eq!(renamed_entry["name"], "alpha-v2");
    assert_eq!(renamed_entry["short"], "AlphaV2");
    assert_eq!(renamed_entry["address"], "herdr/main/alpha-v2@w1:p1");
    assert_eq!(renamed_entry["child_instance_ids"], json!([child_inst_id]));
    let child_entry = listed
        .iter()
        .find(|a| a["instance_id"] == child_inst_id)
        .unwrap();
    assert_eq!(child_entry["parent_instance_id"], alpha_inst_id);
    assert_eq!(child_entry["parent_address"], "herdr/main/alpha-v2@w1:p1");

    // 8. Verify pending `delivery_queue` item STILL delivers automatically to renamed `alpha-v2`
    //    once the input draft is cleared!
    fs::remove_file(sb.mock_state.join("screen_w1_p1.txt")).unwrap();
    let q_deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let delivs = sb.read_jsonl("deliveries.jsonl");
        if delivs
            .iter()
            .any(|d| d["pane"] == "w1:p1" && d["text"].as_str().unwrap().contains(&queued_ask_id))
        {
            break;
        }
        assert!(
            Instant::now() < q_deadline,
            "queued message {queued_ask_id} must still deliver to renamed alpha-v2: {delivs:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }

    // 9. Verify open ask reply paths BOTH ways survive rename without breaking:
    //    (a) `alpha-v2` replies to `ask_to_alpha_id` (original recipient identity preserved!).
    let reply_from_renamed = sb.run_cli(
        &["reply", &ask_to_alpha_id, "--json"],
        &alpha_env,
        Some("Answer after safe rename"),
    );
    assert!(
        reply_from_renamed.status.success(),
        "renamed alpha-v2 must still reply to open ask: stdout={} stderr={}",
        String::from_utf8_lossy(&reply_from_renamed.stdout),
        String::from_utf8_lossy(&reply_from_renamed.stderr)
    );
    let peer_got = sb.run_cli(&["result", &ask_to_alpha_id, "--json"], &peer_env, None);
    assert!(peer_got.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&peer_got.stdout).unwrap()["data"]["reply"]["body"],
        "Answer after safe rename"
    );

    //    (b) `peer` replies to `ask_from_alpha_id` using the NEW name `alpha-v2` (and notification
    //        is delivered back to `w1:p1`!).
    let pre_notif = sb.read_jsonl("deliveries.jsonl").len();
    let reply_to_renamed = sb.run_cli(
        &["reply", "alpha-v2", "--re", &ask_from_alpha_id, "--json"],
        &peer_env,
        Some("Reply routed back to renamed requester"),
    );
    assert!(
        reply_to_renamed.status.success(),
        "peer must be able to reply to renamed requester: stdout={} stderr={}",
        String::from_utf8_lossy(&reply_to_renamed.stdout),
        String::from_utf8_lossy(&reply_to_renamed.stderr)
    );
    let post_delivs = sb.read_jsonl("deliveries.jsonl");
    assert!(
        post_delivs[pre_notif..]
            .iter()
            .any(|d| d["pane"] == "w1:p1"
                && d["text"].as_str().unwrap().contains(&ask_from_alpha_id)),
        "reply notification must still route to renamed requester w1:p1"
    );

    // 10. Verify parent-child ownership intact: `alpha-v2` can still `peek` and `dismiss` `alpha-sub`!
    let peek_child = sb.run_cli(&["peek", "alpha-sub", "--json"], &alpha_env, None);
    assert!(
        peek_child.status.success(),
        "renamed parent must still own & peek sub-agent: stdout={} stderr={}",
        String::from_utf8_lossy(&peek_child.stdout),
        String::from_utf8_lossy(&peek_child.stderr)
    );
    let dismiss_child = sb.run_cli(&["dismiss", "alpha-sub", "--json"], &alpha_env, None);
    assert!(
        dismiss_child.status.success(),
        "renamed parent must still dismiss sub-agent: stdout={} stderr={}",
        String::from_utf8_lossy(&dismiss_child.stdout),
        String::from_utf8_lossy(&dismiss_child.stderr)
    );

    // 11. Reject renaming an exited/stale instance (`child_inst_id` after dismiss) -> `stale_instance`!
    let stale_ended = claude.call_tool(
        16,
        "rename_agent",
        json!({
            "to": format!("instance:{child_inst_id}"),
            "full_name": "zombie"
        }),
    );
    assert_eq!(stale_ended["result"]["isError"], true);
    assert_eq!(
        stale_ended["result"]["structuredContent"]["error"]["code"],
        "stale_instance"
    );

    // 12. Verify ambiguous-provenance desktop (`deepseek-desktop`) requires local confirmation for
    //     `rename_agent` (`deny` -> `auth_denied` with 0 renames).
    assert!(
        sb.run_cli(
            &["manage", "upgrade", "deepseek-desktop", "--json"],
            &[],
            None
        )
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
    let ds_denied = ds_full.call_tool(
        17,
        "rename_agent",
        json!({
            "to": format!("instance:{alpha_inst_id}"),
            "full_name": "unauthorized-rename"
        }),
    );
    assert_eq!(ds_denied["result"]["isError"], true);
    assert_eq!(
        ds_denied["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    ds_full.close();

    // 13. Verify `patmat manage rename` on `hc` host via Explicit Management CLI!
    let hc_rename = sb.run_cli(
        &[
            "manage",
            "rename",
            "hc/app/hc-lead@t1",
            "hc-lead-v2",
            "--name",
            "HcLead2",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        hc_rename.status.success(),
        "manage rename on hc failed: stdout={} stderr={}",
        String::from_utf8_lossy(&hc_rename.stdout),
        String::from_utf8_lossy(&hc_rename.stderr)
    );
    let hc_rdoc: Value = serde_json::from_slice(&hc_rename.stdout).unwrap();
    assert_eq!(hc_rdoc["ok"], true);
    assert_eq!(hc_rdoc["data"]["host"], "hc");
    assert_eq!(hc_rdoc["data"]["full_name"], "hc-lead-v2");
    assert_eq!(hc_rdoc["data"]["short"], "HcLead2");
    assert_eq!(hc_rdoc["data"]["address"], "hc/app/hc-lead-v2@t1");
    assert_eq!(hc_rdoc["data"]["long_term_card_modified"], false);

    claude.close();

    // 14. Verify `long_term_cards` was NOT modified automatically by `rename_agent`
    //     (`patmat card --remember` is still required to update long-term cards)!
    let after_ltc_rows: Vec<(String, Option<String>)> = {
        let store = sb.open_store();
        store
            .list_long_term_cards()
            .unwrap()
            .into_iter()
            .map(|c| (c.full_name, c.short))
            .collect()
    };
    assert_eq!(
        after_ltc_rows, initial_ltc_rows,
        "rename_agent MUST NOT modify long_term_cards automatically"
    );
}

#[test]
fn ac5_cli_mid_launch_close_same_name_impostor_isolation_and_yes_bypass_rejection() {
    let sb = Issue36Sandbox::new(false);
    sb.setup_claude_and_deepseek(false);
    let alpha_env = sb.alpha_env();
    let peer_env = sb.peer_env();

    // 1. `--yes` bypass MUST be rejected on both `manage start` and `manage rename`.
    for bad_args in [
        vec!["manage", "start", "--yes", "--host", "herdr", "claude"],
        vec!["manage", "rename", "--yes", "alpha", "alpha2"],
    ] {
        let out = sb.run_cli(&bad_args, &[], None);
        assert_eq!(out.status.code(), Some(2), "args={bad_args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--yes"),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. CLI `patmat manage start` killed mid-launch (during host start delay) MUST NOT terminate
    //    the launched Main Agent; daemon finishes launch & delivers first prompt, and CLI can
    //    recover the launched agent and its result!
    fs::write(sb.mock_state.join("start_delay_ms"), "0.6").unwrap();
    let mut cli_child = sb
        .base_cmd()
        .args([
            "manage",
            "start",
            "--host",
            "herdr",
            "--session",
            "main",
            "--cwd",
            &sb.project_alpha.display().to_string(),
            "claude",
            "--full-name",
            "cli-survivor",
            "--prompt",
            "Finish even if CLI closes mid-launch",
            "--json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Wait until `herdr agent start` has started, then SIGKILL the initiating CLI process!
    thread::sleep(Duration::from_millis(350));
    let _ = cli_child.kill();
    let _ = cli_child.wait();
    fs::remove_file(sb.mock_state.join("start_delay_ms")).unwrap();

    // Poll `patmat manage who --json` and `deliveries.jsonl` -> `cli-survivor` MUST be live and
    // have received its first prompt!
    let deadline = Instant::now() + Duration::from_secs(6);
    let survivor_pane = loop {
        let who = sb.run_cli(&["manage", "who", "--json"], &[], None);
        if who.status.success() {
            let doc: Value = serde_json::from_slice(&who.stdout).unwrap();
            if let Some(a) = doc["data"]["agents"]
                .as_array()
                .and_then(|arr| arr.iter().find(|x| x["name"] == "cli-survivor"))
            {
                let pane = a["pane_id"].as_str().unwrap().to_string();
                let delivs = sb.read_jsonl("deliveries.jsonl");
                if delivs.iter().any(|d| d["pane"] == pane) {
                    break pane;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "CLI-launched Main Agent must survive mid-launch client SIGKILL and receive first prompt"
        );
        thread::sleep(Duration::from_millis(80));
    };
    // Have `cli-survivor` reply explicitly -> original CLI initiator recovers result via `manage tasks` + `manage result`!
    let tasks_out = sb.run_cli(
        &["manage", "tasks", "--agent", "cli-survivor", "--json"],
        &[],
        None,
    );
    assert!(tasks_out.status.success());
    let tasks_doc: Value = serde_json::from_slice(&tasks_out.stdout).unwrap();
    let survivor_ask_id = tasks_doc["data"]["tasks"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let survivor_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", survivor_pane.as_str()),
        ("HERDR_SOCKET_PATH", sb.herdr_main_sock.as_str()),
    ];
    let rep = sb.run_cli(
        &["reply", &survivor_ask_id, "--json"],
        &survivor_env,
        Some("CLI survivor completed task cleanly"),
    );
    assert!(rep.status.success());
    let res_out = sb.run_cli(
        &["manage", "result", &survivor_ask_id, "--body-only"],
        &[],
        None,
    );
    assert!(res_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&res_out.stdout).trim(),
        "CLI survivor completed task cleanly"
    );

    // 3. Same-name impostor scenario after safe rename:
    //    - `peer` asks `alpha`.
    //    - Rename `alpha` -> `alpha-real`.
    //    - Launch a NEW independent Main Agent taking the old name `alpha` (same-name impostor!).
    //    - Impostor `alpha` MUST NOT be allowed to reply to `alpha-real`'s open ask!
    //    - `alpha-real` STILL replies to its original ask cleanly!
    let open_ask_out = sb.run_cli(
        &["ask", "alpha", "-s", "ImpostorGuard", "--json"],
        &peer_env,
        Some("Only true original alpha may answer"),
    );
    assert!(open_ask_out.status.success());
    let open_ask_id = serde_json::from_slice::<Value>(&open_ask_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let rn = sb.run_cli(
        &[
            "manage",
            "rename",
            "herdr/main/alpha@w1:p1",
            "alpha-real",
            "--json",
        ],
        &[],
        None,
    );
    assert!(rn.status.success());

    let impostor_start = sb.run_cli(
        &[
            "manage",
            "start",
            "--host",
            "herdr",
            "--session",
            "main",
            "--cwd",
            &sb.project_alpha.display().to_string(),
            "claude",
            "--full-name",
            "alpha",
            "--no-prompt",
            "--json",
        ],
        &[],
        None,
    );
    assert!(impostor_start.status.success());
    let impostor_pane =
        serde_json::from_slice::<Value>(&impostor_start.stdout).unwrap()["data"]["pane_id"]
            .as_str()
            .unwrap()
            .to_string();
    let impostor_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", impostor_pane.as_str()),
        ("HERDR_SOCKET_PATH", sb.herdr_main_sock.as_str()),
    ];

    // Impostor `alpha` tries to hijack the open ask -> REJECTED!
    let hijack = sb.run_cli(
        &["reply", &open_ask_id, "--json"],
        &impostor_env,
        Some("Spoofed reply from impostor"),
    );
    assert!(!hijack.status.success());
    let hijack_doc: Value = serde_json::from_slice(&hijack.stdout).unwrap();
    assert_eq!(hijack_doc["error"]["code"], "not_recipient");

    // Renaming `alpha-real` back to `alpha` while impostor holds `alpha` -> `operation_conflict`!
    let collide = sb.run_cli(
        &[
            "manage",
            "rename",
            "herdr/main/alpha-real@w1:p1",
            "alpha",
            "--json",
        ],
        &[],
        None,
    );
    assert!(!collide.status.success());
    let collide_doc: Value = serde_json::from_slice(&collide.stdout).unwrap();
    assert_eq!(collide_doc["error"]["code"], "operation_conflict");

    // True `alpha-real` (original instance on `w1:p1`) replies cleanly!
    let real_reply = sb.run_cli(
        &["reply", &open_ask_id, "--json"],
        &alpha_env,
        Some("Authentic reply from renamed alpha-real"),
    );
    assert!(real_reply.status.success());
}

/// Regression test for Spec Review Blocker #4 (D4):
/// `patmat manage start --prompt ... --wait <N>` MUST succeed under per-operation CLI auth
/// (without an active continuous CLI management session), reusing the bound `"start"` `CliGrant`
/// for the single bounded `get_result` wait on the admitted initial `ask_id` instead of failing
/// with `auth_denied` ("management authorization grant was already consumed").
#[test]
fn issue36_manage_start_prompt_wait_succeeds_under_per_op_cli_auth() {
    let sb = Issue36Sandbox::new(false);

    // Ensure daemon is up and NO continuous CLI management session exists.
    let who = sb.run_cli(&["manage", "who", "--json"], &[], None);
    assert!(
        who.status.success(),
        "initial manage who failed: {}",
        String::from_utf8_lossy(&who.stderr)
    );

    // Spawn `patmat manage start --prompt ... --wait 8 --json` using strictly per-op CLI auth
    // (non-TTY piped stdio, no `manage session start`).
    let mut cmd = sb.base_cmd();
    cmd.args([
        "manage",
        "start",
        "--host",
        "herdr",
        "--session",
        "main",
        "--cwd",
        &sb.project_alpha.display().to_string(),
        "claude",
        "--full-name",
        "wait-start-main",
        "--prompt",
        "Answer this first prompt under per-op CLI auth",
        "--wait",
        "8",
        "--json",
    ])
    .stdin(Stdio::null());
    let wait_thread = thread::spawn(move || cmd.output().unwrap());

    // Wait for the newly started Main Agent to receive its first prompt envelope on `herdr`,
    // extract the admitted `ask_id` and `pane_id`, and commit an explicit reply from that pane.
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut delivered_ask: Option<(String, String)> = None;
    while Instant::now() < deadline {
        for v in sb.read_jsonl("deliveries.jsonl") {
            let text = v["text"].as_str().unwrap_or("");
            if text.contains("Answer this first prompt under per-op CLI auth") {
                if let Some(start_idx) = text
                    .find("mgr-")
                    .or_else(|| text.find("ask-"))
                    .or_else(|| text.find("ask_"))
                {
                    let rest = &text[start_idx..];
                    let id_len = rest
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                        .count();
                    let ask_id = rest[..id_len].to_string();
                    let pane_id = v["pane"].as_str().unwrap_or("").to_string();
                    if !ask_id.is_empty() && !pane_id.is_empty() {
                        delivered_ask = Some((ask_id, pane_id));
                        break;
                    }
                }
            }
        }
        if delivered_ask.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let (ask_id, pane_id) =
        delivered_ask.expect("first prompt envelope must be delivered to started Main Agent");

    let agent_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", pane_id.as_str()),
        ("HERDR_SOCKET_PATH", sb.herdr_main_sock.as_str()),
    ];
    let rep = sb.run_cli(
        &["reply", &ask_id, "--json"],
        &agent_env,
        Some("PER_OP_START_WAIT_REPLY_OK"),
    );
    assert!(
        rep.status.success(),
        "reply to start --prompt ask failed: {}",
        String::from_utf8_lossy(&rep.stderr)
    );

    let wait_out = wait_thread.join().unwrap();
    assert!(
        wait_out.status.success(),
        "manage start --prompt --wait under per-op CLI auth MUST succeed (not auth_denied): stdout={} stderr={}",
        String::from_utf8_lossy(&wait_out.stdout),
        String::from_utf8_lossy(&wait_out.stderr)
    );
    let wait_doc: Value = serde_json::from_slice(&wait_out.stdout).unwrap();
    assert_eq!(wait_doc["ok"], true);
    assert_eq!(wait_doc["data"]["id"], ask_id);
    assert_eq!(wait_doc["data"]["answer"], "answered");
    assert_eq!(
        wait_doc["data"]["reply"]["body"],
        "PER_OP_START_WAIT_REPLY_OK"
    );
}

#[test]
fn fix09_branch_b_codex_first_prompt_lost_receipt_crash_prefix_revoked_and_late_evidence() {
    use patmat_core::config::AfterStartMode;
    use patmat_core::queue::{QueueItemState, ResolutionState, SendClaimState};
    use patmat_store::AfterStartState;

    let sb = Issue36Sandbox::new(false);
    sb.write_config(
        r#"
[main.presets.codex-branch-b]
kind = "codex"
role = "BranchBWorker"

[main.presets.codex-branch-b.after_start]
mode = "first_prompt_prefix"
text = "BRANCH_B_PREFIX_RULE: Stay deterministic."
"#,
    );
    sb.setup_claude_and_deepseek(false);
    let claude_ident = patmat::desktop::profile_for_client("claude-desktop")
        .unwrap()
        .expected_identity();
    let claude_app = sb.create_mock_app(
        "Claude",
        claude_ident.bundle_id,
        claude_ident.team_id,
        claude_ident.signing_policy,
    );
    let wait_file = |path: &Path| {
        let dl = Instant::now() + Duration::from_secs(6);
        while !path.exists() && Instant::now() < dl {
            thread::sleep(Duration::from_millis(15));
        }
        assert!(path.exists(), "timed out waiting for {}", path.display());
    };

    // Enable pre-turn-1 `CreatedIdentityPending` (`agent_session = null`) for newly started codex.
    fs::write(sb.mock_state.join("codex_pre_turn1_pending.flag"), "1").unwrap();

    // -------------------------------------------------------------------------
    // 1. Branch B lost receipt:
    //    - `delivery_queue` row persisted as `delivery_unknown` BEFORE/ON outcome
    //    - target paused (`delivery_unknown`)
    //    - `after_start_states(first_prompt_prefix)` marked `unknown`
    //    - in-place upgrade preserves single `instance_id`
    //    - `close_agent` impact check sees `delivery_unknown`
    //    - `resolve_delivery` finds it by original ID & unpauses target!
    // -------------------------------------------------------------------------
    let mut claude = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude.initialize();
    const UPGRADE_SID_1: &str = "11111111-2222-3333-4444-555555555551";
    fs::write(
        sb.mock_state.join("codex_upgrade_on_prompt.sid"),
        UPGRADE_SID_1,
    )
    .unwrap();
    fs::write(sb.mock_state.join("prompt_fail_new.mode"), "unknown").unwrap();
    let delivs_before_1 = sb.read_jsonl("deliveries.jsonl").len();
    let lost_res = claude.call_tool(
        10,
        "start_agent",
        json!({
            "host": "herdr",
            "session": "main",
            "cwd": sb.project_alpha.display().to_string(),
            "preset": "codex-branch-b",
            "full_name": "codex-b-lost",
            "prompt": "BRANCH_B_LOST_RECEIPT_PROMPT"
        }),
    );
    fs::remove_file(sb.mock_state.join("prompt_fail_new.mode")).unwrap();
    fs::remove_file(sb.mock_state.join("codex_upgrade_on_prompt.sid")).unwrap();

    assert_eq!(lost_res["result"]["isError"], true, "got {lost_res}");
    let lsc = &lost_res["result"]["structuredContent"];
    assert_eq!(lsc["data"]["stage"], "first_prompt_unknown");
    assert_eq!(lsc["data"]["initial_delivery"], "unknown");
    assert_eq!(lsc["data"]["initial_queue_state"], "delivery_unknown");
    assert_eq!(lsc["data"]["after_start"]["state"], "unknown");
    assert_eq!(lsc["error"]["retry_safe"], false);
    let lost_inst_id = lsc["data"]["instance_id"].as_str().unwrap().to_string();
    let lost_ask_id = lsc["data"]["initial_ask_id"].as_str().unwrap().to_string();

    // Exactly ONE real host send containing BOTH prefix and prompt (zero auto-retry!).
    thread::sleep(Duration::from_millis(300));
    let delivs_after_1 = sb.read_jsonl("deliveries.jsonl");
    assert_eq!(delivs_after_1.len(), delivs_before_1 + 1);
    let sent_text = delivs_after_1.last().unwrap()["text"].as_str().unwrap();
    assert!(sent_text.contains("BRANCH_B_PREFIX_RULE"));
    assert!(sent_text.contains("BRANCH_B_LOST_RECEIPT_PROMPT"));

    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let q = store
            .get_queue_item(&lost_ask_id)
            .unwrap()
            .expect("Branch B queue row must exist");
        assert_eq!(q.state, QueueItemState::DeliveryUnknown);
        assert_eq!(q.claim_state, SendClaimState::UncertainSent);
        assert_eq!(q.target_instance_id, lost_inst_id);
        let tqs = store
            .get_target_queue_state(&lost_inst_id)
            .unwrap()
            .unwrap();
        assert_eq!(tqs.paused_reason.as_deref(), Some("delivery_unknown"));
        assert_eq!(tqs.paused_item_id.as_deref(), Some(lost_ask_id.as_str()));
        let inst_rec = store.get_instance(&lost_inst_id).unwrap().unwrap();
        assert_eq!(inst_rec.incarnation_kind, "host_session");
        assert!(inst_rec.incarnation_value.contains(UPGRADE_SID_1));
        assert_eq!(
            store
                .get_after_start_state(&lost_inst_id, AfterStartMode::FirstPromptPrefix)
                .unwrap()
                .unwrap()
                .state,
            AfterStartState::Unknown
        );
    }

    // `close_agent` preview impact check MUST report the Branch B `delivery_unknown` item!
    let close_preview = claude.call_tool(
        11,
        "close_agent",
        json!({ "to": format!("instance:{lost_inst_id}") }),
    );
    let close_sc = &close_preview["result"]["structuredContent"];
    let close_txt = serde_json::to_string(close_sc).unwrap();
    assert!(
        close_txt.contains("delivery_unknown") && close_txt.contains(&lost_ask_id),
        "close_agent impact preview must surface Branch B delivery_unknown: {close_preview}"
    );

    // `resolve_delivery` finds Branch B item by original ID & unpauses target!
    let abandon_res = claude.call_tool(
        12,
        "resolve_delivery",
        json!({
            "id": lost_ask_id,
            "action": "abandon",
            "confirm_not_received": true,
            "user_confirmed": true
        }),
    );
    assert_ne!(abandon_res["result"]["isError"], true, "got {abandon_res}");
    assert_eq!(
        abandon_res["result"]["structuredContent"]["data"]["target_unpaused"],
        true
    );

    // -------------------------------------------------------------------------
    // 2. Branch B prefix failure (explicit host rejection after claim):
    //    `finish_queue_item_failed` resets `first_prompt_prefix` back to `pending`!
    // -------------------------------------------------------------------------
    fs::write(sb.mock_state.join("prompt_fail_new.mode"), "reject").unwrap();
    let fail_res = claude.call_tool(
        13,
        "start_agent",
        json!({
            "host": "herdr",
            "session": "main",
            "cwd": sb.project_alpha.display().to_string(),
            "preset": "codex-branch-b",
            "full_name": "codex-b-prefix-fail",
            "prompt": "BRANCH_B_PREFIX_FAIL_PROMPT"
        }),
    );
    fs::remove_file(sb.mock_state.join("prompt_fail_new.mode")).unwrap();
    assert_eq!(fail_res["result"]["isError"], true, "got {fail_res}");
    let fsc = &fail_res["result"]["structuredContent"];
    assert_eq!(fsc["data"]["stage"], "first_prompt_failed");
    assert_eq!(fsc["data"]["initial_queue_state"], "failed");
    let fail_inst_id = fsc["data"]["instance_id"].as_str().unwrap().to_string();
    let fail_ask_id = fsc["data"]["initial_ask_id"].as_str().unwrap().to_string();
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert_eq!(
            store.get_queue_item(&fail_ask_id).unwrap().unwrap().state,
            QueueItemState::Failed
        );
        assert_eq!(
            store
                .get_after_start_state(&fail_inst_id, AfterStartMode::FirstPromptPrefix)
                .unwrap()
                .unwrap()
                .state,
            AfterStartState::Pending,
            "confirmed host failure on Branch B must reset first_prompt_prefix back to pending"
        );
    }

    // -------------------------------------------------------------------------
    // 3. Branch B revoked auth mid-launch:
    //    revoke desktop client while Branch B waits before claim -> `credential_revoked`,
    //    ZERO host prompt calls, original Main Agent preserved!
    // -------------------------------------------------------------------------
    let delivs_before_rev = sb.read_jsonl("deliveries.jsonl").len();
    fs::write(
        sb.state_dir.join("test_pause_branch_b_before_claim.flag"),
        "1",
    )
    .unwrap();
    let proj_str = sb.project_alpha.display().to_string();
    let t_rev_start = thread::spawn(move || {
        let resp = claude.call_tool(
            14,
            "start_agent",
            json!({
                "host": "herdr",
                "session": "main",
                "cwd": proj_str,
                "preset": "codex-branch-b",
                "full_name": "codex-b-revoked",
                "prompt": "MUST_NEVER_SEND_AFTER_REVOKE"
            }),
        );
        claude.close();
        resp
    });
    wait_file(
        &sb.state_dir
            .join("test_paused_branch_b_before_claim.marker"),
    );
    let rev_out = sb.run_cli(&["manage", "revoke", "claude-desktop", "--json"], &[], None);
    assert!(rev_out.status.success(), "revoke failed: {:?}", rev_out);
    fs::write(
        sb.state_dir
            .join("test_pause_branch_b_before_claim.release"),
        "1",
    )
    .unwrap();
    let rev_start_res = t_rev_start.join().unwrap();
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_paused_branch_b_before_claim.marker"),
    );
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_pause_branch_b_before_claim.release"),
    );
    assert_eq!(
        rev_start_res["result"]["isError"], true,
        "got {rev_start_res}"
    );
    let rsc = &rev_start_res["result"]["structuredContent"];
    assert_eq!(rsc["data"]["stage"], "first_prompt_failed");
    assert_eq!(rsc["error"]["code"], "credential_revoked");
    assert_eq!(
        sb.read_jsonl("deliveries.jsonl").len(),
        delivs_before_rev,
        "revoked auth before Branch B claim MUST produce zero host prompt calls"
    );

    // Re-pair `claude-desktop` for remaining subtests.
    sb.pair_desktop("claude-desktop", &claude_app, true);

    // -------------------------------------------------------------------------
    // 4. Branch B crash after claim -> startup recovery:
    //    daemon exits immediately after atomic Branch B claim (before host send) ->
    //    restart recovers `sending -> delivery_unknown`, pauses target, marks prefix `unknown`,
    //    recovers `start_agent` op to `unknown`, ZERO host sends, `resolve_delivery` finds it!
    // -------------------------------------------------------------------------
    let delivs_before_crash = sb.read_jsonl("deliveries.jsonl").len();
    fs::write(sb.state_dir.join("test_crash_after_claim.flag"), "1").unwrap();
    let mut claude_crash = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude_crash.initialize();
    let proj_str2 = sb.project_alpha.display().to_string();
    let t_crash = thread::spawn(move || {
        claude_crash.send(&json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "start_agent",
                "arguments": {
                    "host": "herdr",
                    "session": "main",
                    "cwd": proj_str2,
                    "preset": "codex-branch-b",
                    "full_name": "codex-b-crash",
                    "prompt": "CRASH_AFTER_CLAIM_PROMPT"
                }
            }
        }));
        claude_crash.close();
    });
    let crash_marker = sb.state_dir.join("test_crashed_after_claim.marker");
    wait_file(&crash_marker);
    let crashed_ask_id = fs::read_to_string(&crash_marker)
        .unwrap()
        .trim()
        .to_string();
    let _ = fs::remove_file(&crash_marker);
    let _ = t_crash.join();
    assert_eq!(
        sb.read_jsonl("deliveries.jsonl").len(),
        delivs_before_crash,
        "crash before host send must leave 0 host prompt calls"
    );

    // Reconnect MCP (auto-starts daemon -> executes startup crash recovery!).
    let mut claude2 = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude2.initialize();
    let _ = claude2.call_tool(21, "list_agents", json!({}));
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let q = store
            .get_queue_item(&crashed_ask_id)
            .unwrap()
            .expect("recovered Branch B queue row");
        assert_eq!(q.state, QueueItemState::DeliveryUnknown);
        assert_eq!(q.claim_state, SendClaimState::UncertainSent);
        assert_eq!(
            q.last_error_code.as_deref(),
            Some("interrupted_during_send")
        );
        let tqs = store
            .get_target_queue_state(&q.target_instance_id)
            .unwrap()
            .unwrap();
        assert_eq!(tqs.paused_reason.as_deref(), Some("delivery_unknown"));
        assert_eq!(tqs.paused_item_id.as_deref(), Some(crashed_ask_id.as_str()));
        assert_eq!(
            store
                .get_after_start_state(&q.target_instance_id, AfterStartMode::FirstPromptPrefix)
                .unwrap()
                .unwrap()
                .state,
            AfterStartState::Unknown
        );
    }
    let crash_abandon = claude2.call_tool(
        22,
        "resolve_delivery",
        json!({
            "id": crashed_ask_id,
            "action": "abandon",
            "confirm_not_received": true,
            "user_confirmed": true
        }),
    );
    assert_ne!(
        crash_abandon["result"]["isError"], true,
        "got {crash_abandon}"
    );
    assert_eq!(
        crash_abandon["result"]["structuredContent"]["data"]["target_unpaused"],
        true
    );

    // -------------------------------------------------------------------------
    // 5. Branch B late real evidence (Codex rollout JSONL arriving AFTER `start_agent`
    //    returned `first_prompt_unknown` while still `host_terminal`):
    //    calling `resolve_delivery(redispatch)` directly upgrades the SAME `instance_id`
    //    in place, matches the real rollout transcript, auto-reconciles & unpauses target,
    //    and REFUSES duplicate `redispatch` with `operation_conflict` (host sends stay 1)!
    // -------------------------------------------------------------------------
    fs::write(sb.mock_state.join("prompt_fail_new.mode"), "unknown").unwrap();
    let delivs_before_late = sb.read_jsonl("deliveries.jsonl").len();
    let late_start = claude2.call_tool(
        30,
        "start_agent",
        json!({
            "host": "herdr",
            "session": "main",
            "cwd": sb.project_alpha.display().to_string(),
            "preset": "codex-branch-b",
            "full_name": "codex-b-late",
            "prompt": "BRANCH_B_LATE_EVIDENCE_PROMPT"
        }),
    );
    fs::remove_file(sb.mock_state.join("prompt_fail_new.mode")).unwrap();
    assert_eq!(late_start["result"]["isError"], true, "got {late_start}");
    let late_data = &late_start["result"]["structuredContent"]["data"];
    assert_eq!(late_data["stage"], "first_prompt_unknown");
    let late_inst_id = late_data["instance_id"].as_str().unwrap().to_string();
    let late_pane_id = late_data["pane_id"].as_str().unwrap().to_string();
    let late_ask_id = late_data["initial_ask_id"].as_str().unwrap().to_string();
    assert_eq!(
        sb.read_jsonl("deliveries.jsonl").len(),
        delivs_before_late + 1
    );

    // Confirm instance is still `host_terminal` right after `start_agent` returned.
    let late_marker = {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert_eq!(
            store
                .get_instance(&late_inst_id)
                .unwrap()
                .unwrap()
                .incarnation_kind,
            "host_terminal"
        );
        store
            .get_queue_item(&late_ask_id)
            .unwrap()
            .unwrap()
            .input_marker
    };

    // Now Codex finishes Turn 1 asynchronously: live `herdr` reports real `codex` session ID
    // AND real Codex rollout JSONL contains the exact `input_marker` + `task_complete`!
    const LATE_CODEX_SID: &str = "11111111-2222-3333-4444-555555555559";
    let agents_path = sb.mock_state.join("agents_main.json");
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(&agents_path).unwrap()).unwrap();
    for ag in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if ag["pane_id"].as_str() == Some(late_pane_id.as_str()) {
            ag["agent_session"] = json!({
                "agent": "codex",
                "kind": "id",
                "value": LATE_CODEX_SID,
                "source": "herdr:codex"
            });
        }
    }
    fs::write(
        &agents_path,
        serde_json::to_string_pretty(&agents_doc).unwrap(),
    )
    .unwrap();
    sb.append_codex_rollout_lines(
        LATE_CODEX_SID,
        &[
            json!({
                "type": "session_meta",
                "payload": { "id": LATE_CODEX_SID, "cwd": sb.project_alpha.display().to_string() }
            }),
            json!({
                "type": "event_msg",
                "payload": { "type": "task_started", "turn_id": "turn-late-1" }
            }),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "user_message",
                    "message": format!("{late_marker}\nBRANCH_B_LATE_EVIDENCE_PROMPT")
                }
            }),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "turn-late-1",
                    "last_agent_message": "LATE_EVIDENCE_REAL_ANSWER"
                }
            }),
        ],
    );

    // Call `resolve_delivery(redispatch)` directly WITHOUT calling `list_agents` first!
    let late_redispatch = claude2.call_tool(
        31,
        "resolve_delivery",
        json!({
            "id": late_ask_id,
            "action": "redispatch",
            "confirm_not_received": true,
            "user_confirmed": true
        }),
    );
    assert_eq!(
        late_redispatch["result"]["isError"], true,
        "got {late_redispatch}"
    );
    assert_eq!(
        late_redispatch["result"]["structuredContent"]["error"]["code"], "operation_conflict",
        "late real evidence MUST block duplicate redispatch: {late_redispatch}"
    );

    // Single `instance_id` preserved on in-place upgrade, resolution auto-confirmed, target unpaused,
    // and host delivery count stays strictly 1 (zero duplicate send)!
    assert_eq!(
        sb.read_jsonl("deliveries.jsonl").len(),
        delivs_before_late + 1
    );
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let inst_after = store.get_instance(&late_inst_id).unwrap().unwrap();
        assert_eq!(inst_after.incarnation_kind, "host_session");
        assert!(inst_after.incarnation_value.contains(LATE_CODEX_SID));
        let res_after = store
            .get_delivery_resolution(&late_ask_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            res_after.resolution_state,
            ResolutionState::AutoConfirmedReceived
        );
        let tqs_after = store
            .get_target_queue_state(&late_inst_id)
            .unwrap()
            .unwrap();
        assert_eq!(tqs_after.paused_reason, None);
    }

    claude2.close();
}

#[test]
fn fix07_2_rename_agent_linearization_partial_failure_and_same_name_replacement() {
    let sb = Issue36Sandbox::new(false);
    sb.setup_claude_and_deepseek(false);
    let claude_ident = patmat::desktop::profile_for_client("claude-desktop")
        .unwrap()
        .expected_identity();
    let claude_app = sb.create_mock_app(
        "Claude",
        claude_ident.bundle_id,
        claude_ident.team_id,
        claude_ident.signing_policy,
    );
    let wait_file = |path: &Path| {
        let dl = Instant::now() + Duration::from_secs(6);
        while !path.exists() && Instant::now() < dl {
            thread::sleep(Duration::from_millis(15));
        }
        assert!(path.exists(), "timed out waiting for {}", path.display());
    };

    // -------------------------------------------------------------------------
    // 1. Revoke while rename waits on `client_mutation_lock`:
    //    `rename_agent` MUST fail with `credential_revoked` and ZERO host `update_card` calls!
    // -------------------------------------------------------------------------
    let mut claude1 = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude1.initialize();
    let _ = claude1.call_tool(1, "list_agents", json!({}));

    let renames_before_1 = sb.read_jsonl("herdr_renames.jsonl").len();
    fs::write(
        sb.state_dir.join("test_pause_revoke_in_client_lock.flag"),
        "1",
    )
    .unwrap();
    let mut rev_cmd = sb.base_cmd();
    rev_cmd.args(["manage", "revoke", "claude-desktop", "--json"]);
    let t_revoke_1 = thread::spawn(move || rev_cmd.output().unwrap());
    wait_file(
        &sb.state_dir
            .join("test_paused_revoke_in_client_lock.marker"),
    );

    // Start `rename_agent` while `revoke` holds `client_mutation_lock` (client NOT yet revoked
    // in SQLite, so `rename_agent` passes Stage 0 auth and blocks directly on `client_mutation_lock`!).
    let t_rename_1 = thread::spawn(move || {
        let res = claude1.call_tool(
            2,
            "rename_agent",
            json!({ "to": "herdr/main/alpha@w1:p1", "full_name": "alpha-should-not-rename" }),
        );
        claude1.close();
        res
    });
    thread::sleep(Duration::from_millis(150));
    fs::write(
        sb.state_dir
            .join("test_pause_revoke_in_client_lock.release"),
        "1",
    )
    .unwrap();

    let rev_out_1 = t_revoke_1.join().unwrap();
    let rename_res_1 = t_rename_1.join().unwrap();
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_paused_revoke_in_client_lock.marker"),
    );
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_pause_revoke_in_client_lock.release"),
    );

    assert!(
        rev_out_1.status.success(),
        "revoke 1 failed: {:?}",
        rev_out_1
    );
    assert_eq!(
        rename_res_1["result"]["isError"], true,
        "got {rename_res_1}"
    );
    assert_eq!(
        rename_res_1["result"]["structuredContent"]["error"]["code"], "credential_revoked",
        "rename waiting on lock behind revoke MUST return credential_revoked: {rename_res_1}"
    );
    assert_eq!(
        sb.read_jsonl("herdr_renames.jsonl").len(),
        renames_before_1,
        "revoked rename MUST produce ZERO host update_card calls"
    );

    // -------------------------------------------------------------------------
    // 2. Rename wins `client_mutation_lock` before revoke -> legal serialized outcome:
    //    rename finishes host + DB atomically, THEN revoke commits -> both host & DB show
    //    new name (zero split-brain!) and client is revoked afterwards!
    // -------------------------------------------------------------------------
    sb.pair_desktop("claude-desktop", &claude_app, true);
    let mut claude2 = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude2.initialize();

    fs::write(
        sb.state_dir.join("test_pause_rename_in_client_lock.flag"),
        "1",
    )
    .unwrap();
    let t_rename_2 = thread::spawn(move || {
        let res = claude2.call_tool(
            10,
            "rename_agent",
            json!({ "to": "herdr/main/alpha@w1:p1", "full_name": "alpha-won-lock" }),
        );
        (claude2, res)
    });
    wait_file(
        &sb.state_dir
            .join("test_paused_rename_in_client_lock.marker"),
    );

    let mut rev_cmd2 = sb.base_cmd();
    rev_cmd2.args(["manage", "revoke", "claude-desktop", "--json"]);
    let rev_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rev_done_c = std::sync::Arc::clone(&rev_done);
    let t_revoke_2 = thread::spawn(move || {
        let out = rev_cmd2.output().unwrap();
        rev_done_c.store(true, std::sync::atomic::Ordering::SeqCst);
        out
    });
    thread::sleep(Duration::from_millis(150));
    assert!(
        !rev_done.load(std::sync::atomic::Ordering::SeqCst),
        "revoke MUST wait for rename's client_mutation_lock critical section"
    );
    fs::write(
        sb.state_dir
            .join("test_pause_rename_in_client_lock.release"),
        "1",
    )
    .unwrap();

    let (mut claude2, rename_res_2) = t_rename_2.join().unwrap();
    let rev_out_2 = t_revoke_2.join().unwrap();
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_paused_rename_in_client_lock.marker"),
    );
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_pause_rename_in_client_lock.release"),
    );

    assert_ne!(
        rename_res_2["result"]["isError"], true,
        "got {rename_res_2}"
    );
    assert_eq!(
        rename_res_2["result"]["structuredContent"]["data"]["full_name"],
        "alpha-won-lock"
    );
    assert!(
        rev_out_2.status.success(),
        "revoke 2 failed: {:?}",
        rev_out_2
    );

    // Verify zero split-brain: BOTH host and DB record `alpha-won-lock`, and next desktop call is revoked!
    let host_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents_main.json")).unwrap())
            .unwrap();
    let p1_name = host_doc["result"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == "w1:p1")
        .unwrap()["name"]
        .as_str()
        .unwrap();
    assert_eq!(p1_name, "alpha-won-lock");
    let renamed_inst_id = rename_res_2["result"]["structuredContent"]["data"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert_eq!(
            store
                .get_instance(&renamed_inst_id)
                .unwrap()
                .unwrap()
                .current_name
                .as_deref(),
            Some("alpha-won-lock")
        );
    }
    let post_rev_call = claude2.call_tool(11, "list_agents", json!({}));
    assert_eq!(post_rev_call["result"]["isError"], true);
    assert_eq!(
        post_rev_call["result"]["structuredContent"]["error"]["code"],
        "credential_revoked"
    );
    claude2.close();

    // -------------------------------------------------------------------------
    // 3. Host-changed + DB-commit-failed:
    //    MUST return explicit partial-failure / reconcile error (`retry_safe = false`,
    //    `stage = "reconcile"`), NEVER report success, NEVER blindly rollback host card!
    // -------------------------------------------------------------------------
    sb.pair_desktop("claude-desktop", &claude_app, true);
    let mut claude3 = sb.spawn_manage_mcp("claude-desktop");
    let _ = claude3.initialize();

    let renames_before_fault = sb.read_jsonl("herdr_renames.jsonl").len();
    fs::write(sb.state_dir.join("test_rename_commit_fault.flag"), "1").unwrap();
    let fault_res = claude3.call_tool(
        20,
        "rename_agent",
        json!({ "to": "herdr/main/alpha-won-lock@w1:p1", "full_name": "alpha-partial" }),
    );
    assert_eq!(fault_res["result"]["isError"], true, "got {fault_res}");
    let ferr = &fault_res["result"]["structuredContent"]["error"];
    assert_eq!(ferr["stage"], "reconcile");
    assert_eq!(ferr["retry_safe"], false);
    assert!(
        ferr["message"]
            .as_str()
            .unwrap_or("")
            .contains("partial failure requires reconciliation"),
        "expected explicit partial-failure reconcile message, got {fault_res}"
    );
    // Host card changed ONCE, ZERO blind rollback rename call!
    assert_eq!(
        sb.read_jsonl("herdr_renames.jsonl").len(),
        renames_before_fault + 1
    );
    // Reconcile via `list_agents` brings DB in sync with host (`alpha-partial`).
    let _ = claude3.call_tool(21, "list_agents", json!({}));

    // -------------------------------------------------------------------------
    // 4. New same-name instance does NOT inherit rename:
    //    replace `w1:p1` with a brand-new incarnation keeping exact same name `alpha-partial`
    //    while `rename_agent` is paused before `inspect`/`update_card` -> `stale_instance`
    //    and ZERO host rename calls!
    // -------------------------------------------------------------------------
    let renames_before_replace = sb.read_jsonl("herdr_renames.jsonl").len();
    fs::write(
        sb.state_dir.join("test_pause_rename_in_client_lock.flag"),
        "1",
    )
    .unwrap();
    let t_rename_4 = thread::spawn(move || {
        let res = claude3.call_tool(
            30,
            "rename_agent",
            json!({ "to": "herdr/main/alpha-partial@w1:p1", "full_name": "alpha-never-inherit" }),
        );
        claude3.close();
        res
    });
    wait_file(
        &sb.state_dir
            .join("test_paused_rename_in_client_lock.marker"),
    );

    let agents_path = sb.mock_state.join("agents_main.json");
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(&agents_path).unwrap()).unwrap();
    for ag in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if ag["pane_id"] == "w1:p1" {
            ag["agent_session"] = json!({
                "agent": "codex",
                "kind": "id",
                "value": "99999999-aaaa-bbbb-cccc-dddddddddddd",
                "source": "herdr:codex"
            });
        }
    }
    fs::write(
        &agents_path,
        serde_json::to_string_pretty(&agents_doc).unwrap(),
    )
    .unwrap();
    fs::write(
        sb.state_dir
            .join("test_pause_rename_in_client_lock.release"),
        "1",
    )
    .unwrap();

    let replace_res = t_rename_4.join().unwrap();
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_paused_rename_in_client_lock.marker"),
    );
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_pause_rename_in_client_lock.release"),
    );
    assert_eq!(replace_res["result"]["isError"], true, "got {replace_res}");
    assert_eq!(
        replace_res["result"]["structuredContent"]["error"]["code"], "stale_instance",
        "new same-name instance MUST reject stale rename: {replace_res}"
    );
    assert_eq!(
        sb.read_jsonl("herdr_renames.jsonl").len(),
        renames_before_replace,
        "new same-name instance MUST receive zero host rename calls"
    );
}

// Keep HashMap import clean if not directly used in assertions above.
#[allow(dead_code)]
fn _keep_hashmap_type_used(_m: HashMap<String, String>) {}
