//! End-to-end integration tests for Phase 2 Issue #24 (CLI Startup Readiness, Q14 First-Session
//! Initialization, Hybrid Context Injection, `after_start` Persistence & Recovery, Verified Codex
//! Update-Dialog Safe Skip, Dual-Host ANSI Awareness, `agent_pane_busy` Retry Proof, and Zero
//! Screen Persistence).

#![cfg(feature = "test-support")]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use patmat_core::config::AfterStartMode;
use patmat_proto::capability;
use patmat_store::{AfterStartState, Store};
use serde_json::{Value, json};
use tempfile::TempDir;

struct ReadinessSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    config_dir: PathBuf,
    socket_path: PathBuf,
}

impl ReadinessSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm24-")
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
        // Pre-#31 readiness tests spawn >4 sub-agents sequentially from one parent without
        // dismissing earlier ones; raise isolated sandbox limits here (default 4/10 is tested in
        // `concurrency_worktree_integration`).
        fs::write(
            config_dir.join("config.toml"),
            "[concurrency]\nmax_per_parent = 12\nmax_global = 20\n",
        )
        .unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        ReadinessSandbox {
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

    fn install_dummy_cli(&self, name: &str, version_line: &str) {
        let path = self.bin_dir.join(name);
        let script = format!("#!/usr/bin/env bash\nprintf '%s\\n' '{version_line}'\n");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn write_config(&self, toml: &str) {
        let full = if toml.contains("[concurrency]") {
            toml.to_string()
        } else {
            format!("[concurrency]\nmax_per_parent = 12\nmax_global = 20\n\n{toml}")
        };
        fs::write(self.config_dir.join("config.toml"), full).unwrap();
    }

    fn stop_daemon(&self) {
        let _ = self.cmd(&["daemon", "stop"]).output();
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
        if [ -f "$state/materialize_session_after_prompt" ] && [ -f "$state/prompt_seen" ]; then
          sess_uuid=$(cat "$state/materialize_session_after_prompt")
          mat_st=""
          if [ -f "$state/materialize_status_after_prompt" ]; then
            mat_st=$(cat "$state/materialize_status_after_prompt")
            rm -f "$state/materialize_status_after_prompt"
          fi
          tmp=$(mktemp)
          jq --arg t "$target" --arg u "$sess_uuid" --arg st "$mat_st" \
            '.result.agents |= map(if (.pane_id == $t or .name == $t) then .agent_session = {agent:"codex",source:"herdr:codex",kind:"id",value:$u} | (if $st != "" then .agent_status = $st else . end) else . end)' \
            "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
          rm -f "$state/materialize_session_after_prompt"
        fi
        # Support delayed brief-idle flip on 2nd `agent get` of a spawned pane!
        if [ -f "$state/flip_on_second_get" ] && [ "$target" != "w1:p1" ]; then
          cnt=$(cat "$state/get_cnt_${target}" 2>/dev/null || echo 0)
          cnt=$((cnt + 1))
          printf '%s\n' "$cnt" >"$state/get_cnt_${target}"
          if [ "$cnt" -ge 2 ]; then
            mode=$(cat "$state/flip_on_second_get")
            case "$mode" in
              exit)
                tmp=$(mktemp)
                jq --arg t "$target" '.result.agents |= map(select(.pane_id != $t))' "$state/agents.json" >"$tmp"
                mv "$tmp" "$state/agents.json"
                ;;
              working)
                tmp=$(mktemp)
                jq --arg t "$target" '.result.agents |= map(if .pane_id == $t then .agent_status = "working" else . end)' "$state/agents.json" >"$tmp"
                mv "$tmp" "$state/agents.json"
                ;;
              trust)
                printf 'Do you trust the files in this folder?\n› 1. Yes, proceed\n  2. No, exit\n' >"$state/screen"
                ;;
            esac
          fi
        fi
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$state/agents.json")
        if [ -z "$out" ]; then
          printf '{"error":{"code":"not_found","message":"no agent %s"}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      read)
        if [ -f "$state/read_fail_now" ]; then
          printf '{"error":{"code":"read_failed","message":"screen read failed"}}\n' >&2
          exit 1
        fi
        cat "$state/screen" 2>/dev/null || true
        ;;
      send-keys)
        target=$1; shift
        printf '%s %s\n' "$target" "$*" >>"$state/send_keys.log"
        if [ -f "$state/fail_read_after_keys" ]; then
          : >"$state/read_fail_now"
          rm -f "$state/fail_read_after_keys"
        fi
        if [ -f "$state/screen_after_keys" ]; then
          cp "$state/screen_after_keys" "$state/screen"
          rm -f "$state/screen_after_keys"
        fi
        if [ -f "$state/status_after_keys" ]; then
          st=$(cat "$state/status_after_keys")
          tmp=$(mktemp)
          jq --arg t "$target" --arg st "$st" \
            '.result.agents |= map(if .pane_id == $t then .agent_status = $st else . end)' \
            "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
          rm -f "$state/status_after_keys"
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
      prompt)
        target=$1; text=$2
        : >"$state/prompt_seen"
        jq -cn --arg p "$target" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
        mode=$(cat "$state/prompt_mode" 2>/dev/null || echo ok)
        case "$mode" in
          ok)
            printf '{"result":{"ok":true,"agent_status":"working"}}\n'
            ;;
          stalled)
            printf '{"error":{"code":"agent_prompt_stalled","message":"stalled"}}\n' >&2
            exit 1
            ;;
          blocked)
            printf '{"error":{"code":"agent_blocked","message":"blocked"}}\n' >&2
            exit 1
            ;;
        esac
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
        # Record exact argv passed after `--`!
        jq -cn --arg name "$name" --arg kind "$kind" --arg pane "$pane" --args '$ARGS.positional | {name:$name, kind:$kind, pane:$pane, argv:.}' -- "$@" >>"$state/start_invocations.jsonl"

        if [ -f "$state/pane_busy_fail_count" ]; then
          rem=$(cat "$state/pane_busy_fail_count")
          if [ "$rem" -gt 0 ]; then
            printf '%s\n' $((rem - 1)) >"$state/pane_busy_fail_count"
            if [ -f "$state/pane_busy_inject_existing_agent" ]; then
              tmp=$(mktemp)
              jq --arg n "$name" --arg k "$kind" --arg p "$pane" \
                '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:"tab-1", state_change_seq:1, agent_session:{value:"sess-preexisting",source:"herdr:agent_session"}, tokens:{}}]' \
                "$state/agents.json" >"$tmp"
              mv "$tmp" "$state/agents.json"
            fi
            printf '{"error":{"code":"agent_pane_busy","message":"pane busy"}}\n' >&2
            exit 1
          fi
        fi

        if [ -f "$state/start_exits_immediately" ]; then
          # Do not register agent in agents.json -> immediate inspect returns TargetNotFound!
          printf '{"result":{"ok":true}}\n'
          exit 0
        fi

        tab_id=$(cat "$state/tab_for_${pane}" 2>/dev/null || echo "tab-1")
        st=$(cat "$state/spawn_agent_status" 2>/dev/null || echo "idle")
        tmp=$(mktemp)
        if [ -f "$state/spawn_codex_pre_turn1" ]; then
          tid=$(cat "$state/spawn_codex_pre_turn1")
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg tid "$tid" --arg st "$st" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:$st, cwd:"/tmp", tab_id:$tab, terminal_id:$tid, agent_session:null, state_change_seq:1, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        elif [ -f "$state/spawn_malformed_session" ]; then
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg st "$st" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:$st, cwd:"/tmp", tab_id:$tab, terminal_id:"term_bad", agent_session:"not-an-object", state_change_seq:1, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        elif [ "$kind" = "codex" ]; then
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg st "$st" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:$st, cwd:"/tmp", tab_id:$tab, terminal_id:("term_"+$p), state_change_seq:1, agent_session:{agent:"codex",source:"herdr:codex",kind:"id",value:("uuid-"+$p)}, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        else
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg st "$st" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:$st, cwd:"/tmp", tab_id:$tab, state_change_seq:1, agent_session:{value:("sess-"+$p), source:"herdr:agent_session"}, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        fi
        mv "$tmp" "$state/agents.json"
        if [ -f "$state/start_not_ready" ]; then
          printf '{"error":{"code":"agent_not_ready","message":"dialog prompt"}}\n' >&2
          exit 1
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  pane)
    sub=${2:-}; shift 2
    case "$sub" in
      get)
        if [ -f "$state/pane_info_override" ]; then
          jq -c --arg p "$1" '.result.pane.pane_id = $p' "$state/pane_info_override"
        else
          # Real herdr 0.9.5 `PaneInfo` schema (NO `foreground_process` field!).
          printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"ws1","agent":null,"display_agent":null,"agent_session":null,"agent_status":"unknown"}}}\n' "$1"
        fi
        ;;
      process-info)
        pane=""
        while [ $# -gt 0 ]; do
          case "$1" in
            --pane) pane=$2; shift 2 ;;
            *) shift ;;
          esac
        done
        if [ -f "$state/process_info_fail" ]; then
          printf '{"error":{"code":"process_info_unavailable","message":"process info failed"}}\n' >&2
          exit 1
        fi
        if [ -f "$state/process_info_override" ]; then
          jq -c --arg p "$pane" '.result.process_info.pane_id = $p' "$state/process_info_override"
        else
          printf '{"result":{"process_info":{"pane_id":"%s","shell_pid":27271,"foreground_process_group_id":27271,"foreground_processes":[{"pid":27271,"name":"bash","argv0":"sh","argv":["-sh"],"cmdline":"-sh"}]}}}\n' "$pane"
        fi
        ;;
      report-metadata)
        printf '{"result":{"ok":true}}\n'
        ;;
      close)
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
        tab_id="tab-${seq}"
        pane_id="w1:p$((50 + seq))"
        printf '%s\n' "$tab_id" >"$state/tab_for_${pane_id}"
        printf '{"result":{"tab":{"tab_id":"%s"},"root_pane":{"pane_id":"%s"}}}\n' "$tab_id" "$pane_id"
        ;;
      close|rename)
        printf '{"result":{"ok":true}}\n'
        ;;
      get)
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1}}}\n' "$1"
        ;;
    esac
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
  read)
    cat "$state/hc_screen" 2>/dev/null || true
    ;;
  keys)
    addr=$2; shift 2
    printf '%s %s\n' "$addr" "$*" >>"$state/hc_keys.log"
    if [ -f "$state/hc_screen_after_keys" ]; then
      cp "$state/hc_screen_after_keys" "$state/hc_screen"
      rm -f "$state/hc_screen_after_keys"
    fi
    if [ -f "$state/hc_status_after_keys" ]; then
      st=$(cat "$state/hc_status_after_keys")
      tmp=$(mktemp)
      jq --arg a "$addr" --arg st "$st" \
        '.result.terminals |= map(if .address == $a then .status.state = $st else . end)' \
        "$state/terminals.json" >"$tmp"
      mv "$tmp" "$state/terminals.json"
      rm -f "$state/hc_status_after_keys"
    fi
    printf '{"ok":true}\n'
    ;;
  send)
    addr=$2; text=$3
    jq -cn --arg p "$addr" --arg t "$text" '{pane:$p, text:$t}' >>"$state/hc_deliveries"
    printf '{"started":true}\n'
    ;;
  wait)
    printf '{"ok":true}\n'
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
          shift 2 ;;
        --) shift; break ;;
        *) shift ;;
      esac
    done
    kind=${1:-}
    seq=$(cat "$state/hc_seq" 2>/dev/null || echo 0)
    seq=$((seq + 1))
    printf '%s\n' "$seq" >"$state/hc_seq"
    addr="t$((50 + seq))"
    st=$(cat "$state/hc_spawn_state" 2>/dev/null || echo "idle")
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg c "$cwd" --arg k "$kind" \
      --argjson l "$labels_json" --arg st "$st" --arg parent "${HC_TERMINAL_ID:-}" \
      --argjson pid $((7000 + seq)) --argjson cms $((1700000000000 + seq)) \
      '.result.terminals += [{address:$a, name:$n, state:"live", reported:true, turn:1, pid:$pid, created_ms:$cms, parent:$parent, cwd:$c, foreground:{name:$k, cwd:$c}, status:{app:$k, state:$st}, labels:$l}]' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"address":"%s"}\n' "$addr"
    ;;
esac
"#;
        let path = self.bin_dir.join("hc");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn seed_herdr_parent(&self) {
        fs::write(
            self.mock_state.join("agents.json"),
            json!({
                "result": {
                    "agents": [{
                        "pane_id": "w1:p1",
                        "name": "lead",
                        "agent": "codex",
                        "agent_status": "working",
                        "cwd": "/tmp",
                        "tab_id": "t1",
                        "terminal_id": "term_lead",
                        "state_change_seq": 1,
                        "agent_session": {
                            "agent": "codex",
                            "source": "herdr:codex",
                            "kind": "id",
                            "value": "uuid-lead"
                        },
                        "tokens": {"name": "lead", "sid": "uuid-lead"}
                    }]
                }
            })
            .to_string(),
        )
        .unwrap();
    }

    fn seed_hc_parent(&self) {
        fs::write(
            self.mock_state.join("terminals.json"),
            json!({
                "result": {
                    "terminals": [{
                        "address": "t1",
                        "name": "lead",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "pid": 4001,
                        "created_ms": 1700000000001i64,
                        "cwd": "/tmp",
                        "foreground": {"name": "codex", "cwd": "/tmp"},
                        "status": {"app": "codex", "state": "working"},
                        "labels": {"patmat.name": "lead"}
                    }]
                }
            })
            .to_string(),
        )
        .unwrap();
    }
}

const CODEX_EMPTY_ANSI: &str = concat!(
    "\x1b[0m\x1b[38;2;128;128;128m────────────────────────────────────────────────\x1b[0m\n",
    "\x1b[0m\x1b[1m›\x1b[0m \x1b[0m\x1b[2mAsk Codex to do anything\x1b[0m\n",
    "\x1b[0m\x1b[38;2;128;128;128m────────────────────────────────────────────────\x1b[0m\n",
    "  GPT-6.3-Astra · Context 0% used\n"
);

const CODEX_UPDATE_DIALOG: &str = concat!(
    "Update available! 0.177.3 -> 0.178.0\n",
    "› 1. Update now (runs `npm install -g @openai/codex`)\n",
    "  2. Skip\n",
    "  3. Skip until next version\n"
);

#[test]
fn q14_first_session_init_stages_post_start_upgrade_and_ordinary_ask_still_fail_closed() {
    let sb = ReadinessSandbox::new();
    sb.install_mock_herdr();
    sb.install_dummy_cli("codex", "codex-cli 0.177.3");
    sb.seed_herdr_parent();
    fs::write(sb.mock_state.join("screen"), CODEX_EMPTY_ANSI).unwrap();

    // 0. Verify daemon advertises `spawn.readiness.v1` and runs SQLite schema_version == 2.
    let status = sb.cmd(&["daemon", "status", "--json"]).output();
    drop(status);
    let who = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(who.status.success());
    let st_out = sb.cmd(&["daemon", "status", "--json"]).output().unwrap();
    let st_doc: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(
        st_doc["data"]["schema_version"],
        patmat_store::SCHEMA_VERSION
    );
    let caps = st_doc["data"]["capabilities"].as_array().unwrap();
    assert!(
        caps.iter().any(|c| c == capability::SPAWN_READINESS_V1),
        "daemon must advertise {}: {caps:?}",
        capability::SPAWN_READINESS_V1
    );
    assert!(
        caps.iter().any(|c| c == capability::DELIVERY_QUEUE_V1),
        "daemon must advertise {}: {caps:?}",
        capability::DELIVERY_QUEUE_V1
    );

    // 1. Bare pre-turn-1 `herdr` `codex` -> `created_identity_pending` + `identity_pending`,
    //    while ordinary `ask` MUST STILL fail closed with `identity_unverified` (exit 9)!
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_q14_1").unwrap();
    let sp1 = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "pending-codex",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp1.status.success());
    let sp1_doc: Value = serde_json::from_slice(&sp1.stdout).unwrap();
    assert_eq!(sp1_doc["data"]["readiness"], "identity_pending");
    assert_eq!(
        sp1_doc["data"]["identity_stage"],
        "created_identity_pending"
    );
    assert_eq!(sp1_doc["data"]["input_state"], "empty");

    let ask_blocked = sb.run_with_stdin(
        &["ask", "pending-codex", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-lead"),
        ],
        "cannot bypass identity check",
    );
    assert_eq!(ask_blocked.status.code(), Some(9));
    let ask_doc: Value = serde_json::from_slice(&ask_blocked.stdout).unwrap();
    assert_eq!(ask_doc["error"]["code"], "identity_unverified");
    assert!(!sb.mock_state.join("deliveries").exists());

    // 2. Stage 3b first-session initialization via preset `after_start = post_start_once`:
    //    even when `herdr agent prompt` returns `agent_prompt_stalled`, `agent_session`
    //    materializes on `term_q14_2`, upgrading the child IN PLACE so ordinary `ask` succeeds!
    sb.write_config(
        r#"
[presets.codex_init]
scope = "sub"
kind = "codex"
after_start = { mode = "post_start_once", text = "Acknowledge initialization." }
"#,
    );
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_q14_2").unwrap();
    fs::write(sb.mock_state.join("prompt_mode"), "stalled").unwrap();
    fs::write(
        sb.mock_state.join("materialize_session_after_prompt"),
        "uuid-q14-upgraded",
    )
    .unwrap();

    let sp2 = sb
        .cmd(&[
            "spawn",
            "--preset",
            "codex_init",
            "--cwd",
            "/tmp",
            "--full-name",
            "boot-codex",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(
        sp2.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&sp2.stderr)
    );
    let sp2_doc: Value = serde_json::from_slice(&sp2.stdout).unwrap();
    let boot_child_id = sp2_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(sp2_doc["data"]["readiness"], "ready");
    assert_eq!(
        sp2_doc["data"]["identity_stage"],
        "identity_verified_input_safe"
    );
    assert_eq!(sp2_doc["data"]["after_start"]["mode"], "post_start_once");
    assert_eq!(sp2_doc["data"]["after_start"]["state"], "unknown");

    // SQLite row was upgraded IN PLACE keeping the exact child_instance_id!
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let inst = store.get_instance(&boot_child_id).unwrap().unwrap();
        assert_eq!(inst.incarnation_kind, "host_session");
        assert_eq!(inst.incarnation_value, "v1:term_q14_2:uuid-q14-upgraded");
        let as_rec = store
            .get_after_start_state(&boot_child_id, AfterStartMode::PostStartOnce)
            .unwrap()
            .unwrap();
        assert_eq!(as_rec.state, AfterStartState::Unknown);
    }

    // Subsequent ordinary `ask` to `boot-codex` now succeeds cleanly!
    fs::write(sb.mock_state.join("prompt_mode"), "ok").unwrap();
    let ask_ok = sb.run_with_stdin(
        &["ask", "boot-codex", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-lead"),
        ],
        "now execute turn 1",
    );
    assert!(
        ask_ok.status.success(),
        "ask after Stage 3b upgrade must succeed: {}",
        String::from_utf8_lossy(&ask_ok.stdout)
    );

    // 2b. Stage 3b upgrade when upgraded host status is `unknown` MUST NOT blindly report `ready`
    //     or `identity_verified_input_safe` (#24 MUST-FIX #5)!
    let _ = fs::remove_file(sb.mock_state.join("prompt_seen"));
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_q14_3").unwrap();
    fs::write(sb.mock_state.join("prompt_mode"), "stalled").unwrap();
    fs::write(
        sb.mock_state.join("materialize_session_after_prompt"),
        "uuid-q14-unknown-status",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("materialize_status_after_prompt"),
        "unknown",
    )
    .unwrap();
    let sp2b = sb
        .cmd(&[
            "spawn",
            "--preset",
            "codex_init",
            "--cwd",
            "/tmp",
            "--full-name",
            "boot-codex-unk",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp2b.status.success());
    let sp2b_doc: Value = serde_json::from_slice(&sp2b.stdout).unwrap();
    let boot_unk_id = sp2b_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        sp2b_doc["data"]["readiness"], "unknown",
        "Stage 3b upgrade with status=unknown must NOT blindly claim ready: {sp2b_doc}"
    );
    assert_eq!(
        sp2b_doc["data"]["identity_stage"],
        "identity_verified_not_ready"
    );
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let inst = store.get_instance(&boot_unk_id).unwrap().unwrap();
        assert_eq!(inst.incarnation_kind, "host_session");
        assert_eq!(
            inst.incarnation_value,
            "v1:term_q14_3:uuid-q14-unknown-status"
        );
    }

    // 3. Malformed `agent_session` -> `identity_unverifiable` -> fails closed with exit 9!
    fs::remove_file(sb.mock_state.join("spawn_codex_pre_turn1")).unwrap();
    fs::write(sb.mock_state.join("spawn_malformed_session"), "1").unwrap();
    let sp3 = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "bad-codex",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert_eq!(sp3.status.code(), Some(9));
    let sp3_doc: Value = serde_json::from_slice(&sp3.stdout).unwrap();
    assert_eq!(sp3_doc["error"]["code"], "identity_unverified");

    sb.stop_daemon();
}

#[test]
fn hybrid_context_injection_native_flags_degradation_and_single_delivery() {
    let sb = ReadinessSandbox::new();
    sb.install_mock_herdr();
    sb.install_dummy_cli("codex", "codex-cli 0.177.3");
    sb.seed_herdr_parent();
    fs::write(sb.mock_state.join("screen"), CODEX_EMPTY_ANSI).unwrap();

    // 1. Claude native `--append-system-prompt`, Grok native `--rules`, Codex native `-c developer_instructions=...`
    //    (even when `~/.codex/config.toml` has a multiline `[mcp_servers.patmat]` array!).
    fs::create_dir_all(sb.home_dir.join(".codex")).unwrap();
    fs::write(
        sb.home_dir.join(".codex/config.toml"),
        "model = \"o3\"\n[mcp_servers.patmat]\ncommand = \"patmat\"\nargs = [\n  \"mcp\",\n]\n",
    )
    .unwrap();

    for (kind, full_name, expected_flag) in [
        ("claude", "sub-claude", "--append-system-prompt"),
        ("codex", "sub-codex", "-c developer_instructions=..."),
        ("grok", "sub-grok", "--rules"),
    ] {
        let out = sb
            .cmd(&[
                "spawn",
                kind,
                "--cwd",
                "/tmp",
                "--full-name",
                full_name,
                "--role",
                "audit",
                "--json",
            ])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("CODEX_THREAD_ID", "uuid-lead")
            .output()
            .unwrap();
        assert!(out.status.success(), "spawn {kind} failed");
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["data"]["context_injection"]["strategy"], "native_flag");
        assert_eq!(doc["data"]["context_injection"]["flag"], expected_flag);
        // MUST-FIX #6: `SpawnResult.effective_args` MUST include the actual appended native flag!
        let eff_args: Vec<&str> = doc["data"]["effective_args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        match kind {
            "claude" => assert!(
                eff_args.contains(&"--append-system-prompt"),
                "claude effective_args missing --append-system-prompt: {eff_args:?}"
            ),
            "codex" => assert!(
                eff_args
                    .iter()
                    .any(|a| a.starts_with("developer_instructions=\"")),
                "codex effective_args missing developer_instructions: {eff_args:?}"
            ),
            "grok" => assert!(
                eff_args.contains(&"--rules"),
                "grok effective_args missing --rules: {eff_args:?}"
            ),
            _ => {}
        }
    }

    let inv_log = fs::read_to_string(sb.mock_state.join("start_invocations.jsonl")).unwrap();
    assert!(inv_log.contains("--append-system-prompt"));
    assert!(inv_log.contains("developer_instructions="));
    assert!(inv_log.contains("--rules"));

    // 2. When user `~/.codex/config.toml` defines `developer_instructions`, Codex MUST degrade to
    //    `first_prompt_envelope` (preserving user config!) and deliver context ONCE on ask #1 ONLY!
    fs::write(
        sb.home_dir.join(".codex/config.toml"),
        "developer_instructions = \"KEEP USER CODEX RULES\"\n",
    )
    .unwrap();
    let sp_deg = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "deg-codex",
            "--role",
            "user-cfg-safe",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_deg.status.success());
    let deg_doc: Value = serde_json::from_slice(&sp_deg.stdout).unwrap();
    assert_eq!(
        deg_doc["data"]["context_injection"]["strategy"],
        "first_prompt_envelope"
    );
    assert_eq!(
        deg_doc["data"]["context_injection"]["degraded_reason"],
        "existing_user_codex_developer_instructions"
    );
    let last_inv = fs::read_to_string(sb.mock_state.join("start_invocations.jsonl"))
        .unwrap()
        .lines()
        .last()
        .unwrap()
        .to_string();
    assert!(
        !last_inv.contains("developer_instructions="),
        "must NOT pass -c developer_instructions when user config defines it: {last_inv}"
    );

    // Ask #1 to `deg-codex` includes degraded sub-agent context ONCE; ask #2 (after Turn 1 reply)
    // does NOT!
    let deg_pane = deg_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let deg_thread = format!("uuid-{deg_pane}");
    let a1 = sb.run_with_stdin(
        &["ask", "deg-codex", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-lead"),
        ],
        "first task body",
    );
    assert!(a1.status.success());
    let a1_doc: Value = serde_json::from_slice(&a1.stdout).unwrap();
    let a1_id = a1_doc["data"]["id"].as_str().unwrap().to_string();
    let r1 = sb.run_with_stdin(
        &["reply", &a1_id, "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", &deg_pane),
            ("CODEX_THREAD_ID", &deg_thread),
        ],
        "turn 1 done",
    );
    assert!(r1.status.success());
    let a2 = sb.run_with_stdin(
        &["ask", "deg-codex", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-lead"),
        ],
        "second task body",
    );
    assert!(a2.status.success());

    let deliveries: Vec<Value> = fs::read_to_string(sb.mock_state.join("deliveries"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|d| d["pane"].as_str() == Some(deg_pane.as_str()))
        .collect();
    assert_eq!(deliveries.len(), 2);
    let d1 = deliveries[0]["text"].as_str().unwrap();
    let d2 = deliveries[1]["text"].as_str().unwrap();
    assert!(d1.contains("role: user-cfg-safe"));
    assert!(d1.contains("first task body"));
    assert!(!d2.contains("role: user-cfg-safe"));
    assert!(d2.contains("second task body"));

    // 3. CLI without stable append flag (`gemini`) and `claude -- --system-prompt mine` also degrade!
    let sp_gem = sb
        .cmd(&[
            "spawn",
            "gemini",
            "--cwd",
            "/tmp",
            "--full-name",
            "sub-gemini",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_gem.status.success());
    let gem_doc: Value = serde_json::from_slice(&sp_gem.stdout).unwrap();
    assert_eq!(
        gem_doc["data"]["context_injection"]["strategy"],
        "first_prompt_envelope"
    );
    assert_eq!(
        gem_doc["data"]["context_injection"]["degraded_reason"],
        "no_stable_native_flag"
    );

    let sp_cl_deg = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "deg-claude",
            "--json",
            "--",
            "--system-prompt",
            "keep my prompt",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_cl_deg.status.success());
    let cl_doc: Value = serde_json::from_slice(&sp_cl_deg.stdout).unwrap();
    assert_eq!(
        cl_doc["data"]["context_injection"]["strategy"],
        "first_prompt_envelope"
    );
    assert_eq!(
        cl_doc["data"]["context_injection"]["degraded_reason"],
        "existing_system_prompt_flag"
    );
    assert!(
        !cl_doc["data"]["effective_args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "--append-system-prompt"),
        "degraded claude spawn must not include --append-system-prompt in effective_args"
    );

    // 4. MUST-FIX #2: Codex attached short flags (`-c<k=v>`, `-p<profile>`) and `~/.codex/config.toml`
    //    inline tables MUST degrade safely without overwriting user `developer_instructions`!
    fs::write(sb.home_dir.join(".codex/config.toml"), "model = \"o3\"\n").unwrap();
    let sp_attached_c = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "deg-codex-c",
            "--json",
            "--",
            "-cdeveloper_instructions=\"USER_KEEP\"",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_attached_c.status.success());
    let ac_doc: Value = serde_json::from_slice(&sp_attached_c.stdout).unwrap();
    assert_eq!(
        ac_doc["data"]["context_injection"]["strategy"],
        "first_prompt_envelope"
    );
    assert_eq!(
        ac_doc["data"]["context_injection"]["degraded_reason"],
        "existing_developer_instructions_arg"
    );
    let ac_eff: Vec<&str> = ac_doc["data"]["effective_args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        !ac_eff
            .iter()
            .any(|a| a.starts_with("developer_instructions=\"")),
        "must not append a second developer_instructions: {ac_eff:?}"
    );

    let sp_attached_p = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "deg-codex-p",
            "--json",
            "--",
            "-pwork",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_attached_p.status.success());
    let ap_doc: Value = serde_json::from_slice(&sp_attached_p.stdout).unwrap();
    assert_eq!(
        ap_doc["data"]["context_injection"]["strategy"],
        "first_prompt_envelope"
    );
    assert_eq!(
        ap_doc["data"]["context_injection"]["degraded_reason"],
        "codex_profile_may_define_developer_instructions"
    );

    fs::write(
        sb.home_dir.join(".codex/config.toml"),
        "[profiles]\nwork = { model = \"o3\", developer_instructions = \"KEEP_INLINE_USER_RULES\" }\n",
    )
    .unwrap();
    let sp_inline_cfg = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "deg-codex-inline",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_inline_cfg.status.success());
    let ic_doc: Value = serde_json::from_slice(&sp_inline_cfg.stdout).unwrap();
    assert_eq!(
        ic_doc["data"]["context_injection"]["strategy"],
        "first_prompt_envelope"
    );
    assert_eq!(
        ic_doc["data"]["context_injection"]["degraded_reason"],
        "existing_user_codex_developer_instructions"
    );

    sb.stop_daemon();
}

#[test]
fn after_start_post_start_prefix_byte_limits_and_restart_no_duplicate() {
    let sb = ReadinessSandbox::new();
    sb.install_mock_herdr();
    sb.install_dummy_cli("codex", "codex-cli 0.177.3");
    sb.seed_herdr_parent();
    fs::write(sb.mock_state.join("screen"), CODEX_EMPTY_ANSI).unwrap();

    // 40KB first_prompt_prefix + 60KB ask body > 98,304 byte rendered limit!
    let big_prefix = "P".repeat(45_000);
    sb.write_config(&format!(
        r#"
[presets.big_prefix]
scope = "sub"
kind = "claude"
after_start = {{ mode = "first_prompt_prefix", text = "{big_prefix}" }}

[presets.post_once]
scope = "sub"
kind = "claude"
after_start = {{ mode = "post_start_once", text = "/compact" }}
"#
    ));

    // 1. Spawn `big_prefix` -> first_prompt_prefix persisted as `pending`.
    let sp_pref = sb
        .cmd(&[
            "spawn",
            "--preset",
            "big_prefix",
            "--cwd",
            "/tmp",
            "--full-name",
            "pref-child",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_pref.status.success());
    let pref_doc: Value = serde_json::from_slice(&sp_pref.stdout).unwrap();
    let pref_child_id = pref_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        pref_doc["data"]["after_start"]["mode"],
        "first_prompt_prefix"
    );
    assert_eq!(pref_doc["data"]["after_start"]["state"], "pending");

    // Oversized combined message (`45KB prefix + 55KB body > 98,304B`) MUST fail with exit 2
    // (`message_too_large`), zero deliveries, and leave `after_start_states` still `pending`!
    let huge_body = "B".repeat(55_000);
    let oversized = sb.run_with_stdin(
        &["ask", "pref-child", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-lead"),
        ],
        &huge_body,
    );
    assert_eq!(oversized.status.code(), Some(2));
    let ov_doc: Value = serde_json::from_slice(&oversized.stdout).unwrap();
    assert_eq!(ov_doc["error"]["code"], "message_too_large");
    assert!(!sb.mock_state.join("deliveries").exists());

    // Normal-sized ask succeeds -> prefix attached ONCE -> state becomes `confirmed`!
    let ok_ask = sb.run_with_stdin(
        &["ask", "pref-child", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-lead"),
        ],
        "short ask body",
    );
    assert!(ok_ask.status.success());
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let rec = store
            .get_after_start_state(&pref_child_id, AfterStartMode::FirstPromptPrefix)
            .unwrap()
            .unwrap();
        assert_eq!(rec.state, AfterStartState::Confirmed);
    }

    // 2. Spawn `post_once` when screen is EMPTY -> sends `/compact` ONCE (`confirmed`)!
    let sp_post = sb
        .cmd(&[
            "spawn",
            "--preset",
            "post_once",
            "--cwd",
            "/tmp",
            "--full-name",
            "post-child",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_post.status.success());
    let post_doc: Value = serde_json::from_slice(&sp_post.stdout).unwrap();
    assert_eq!(post_doc["data"]["after_start"]["mode"], "post_start_once");
    assert_eq!(post_doc["data"]["after_start"]["state"], "confirmed");

    // 3. Spawn `post_once` when screen has a USER DRAFT -> refuses to send (`failed`, `input_nonempty`)!
    let deliveries_before = fs::read_to_string(sb.mock_state.join("deliveries"))
        .unwrap()
        .lines()
        .count();
    fs::write(
        sb.mock_state.join("screen"),
        "────────────────────────────────────────\n› 正在输入的草稿\n────────────────────────────────────────\n  ? for shortcuts\n",
    )
    .unwrap();
    let sp_draft = sb
        .cmd(&[
            "spawn",
            "--preset",
            "post_once",
            "--cwd",
            "/tmp",
            "--full-name",
            "draft-child",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_draft.status.success());
    let draft_doc: Value = serde_json::from_slice(&sp_draft.stdout).unwrap();
    assert_eq!(draft_doc["data"]["readiness"], "input_busy");
    assert_eq!(draft_doc["data"]["input_state"], "nonempty");
    assert_eq!(draft_doc["data"]["after_start"]["state"], "failed");
    assert_eq!(
        draft_doc["data"]["after_start"]["error_code"],
        "input_nonempty"
    );
    let deliveries_after = fs::read_to_string(sb.mock_state.join("deliveries"))
        .unwrap()
        .lines()
        .count();
    assert_eq!(
        deliveries_after, deliveries_before,
        "post_start_once MUST NOT send into a non-empty user draft"
    );

    // 4. MUST-FIX #3 Daemon restart recovery:
    //    (a) Live child's unused `first_prompt_prefix` MUST survive a normal daemon restart,
    //        attach ONCE on its first `ask` (`confirmed`), and NEVER repeat on ask #2 or another restart!
    fs::write(sb.mock_state.join("screen"), CODEX_EMPTY_ANSI).unwrap();
    let sp_rec = sb
        .cmd(&[
            "spawn",
            "--preset",
            "big_prefix",
            "--cwd",
            "/tmp",
            "--full-name",
            "restart-child",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_rec.status.success());
    let rec_doc: Value = serde_json::from_slice(&sp_rec.stdout).unwrap();
    let rec_child_id = rec_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let rec_pane = rec_doc["data"]["pane_id"].as_str().unwrap().to_string();

    sb.stop_daemon();
    // Restart daemon via first `ask`: live child's unused `first_prompt_prefix` MUST be preserved
    // and delivered ONCE!
    let after_restart_1 = sb.run_with_stdin(
        &["ask", "restart-child", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-lead"),
        ],
        "first post-restart ask",
    );
    assert!(after_restart_1.status.success());
    let after_restart_1_doc: Value = serde_json::from_slice(&after_restart_1.stdout).unwrap();
    let after_restart_1_id = after_restart_1_doc["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let first_post_deliv: Value = serde_json::from_str(
        fs::read_to_string(sb.mock_state.join("deliveries"))
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    let first_post_text = first_post_deliv["text"].as_str().unwrap();
    assert!(first_post_text.contains("first post-restart ask"));
    assert!(
        first_post_text.contains(&"P".repeat(100)),
        "live child's unused first_prompt_prefix must survive normal daemon restart"
    );
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let rec = store
            .get_after_start_state(&rec_child_id, AfterStartMode::FirstPromptPrefix)
            .unwrap()
            .unwrap();
        assert_eq!(rec.state, AfterStartState::Confirmed);
    }

    // Complete Turn 1 so Turn 2 can open after another daemon restart.
    let rep_restart_1 = sb.run_with_stdin(
        &["reply", &after_restart_1_id, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", &rec_pane)],
        "turn 1 finished",
    );
    assert!(rep_restart_1.status.success());

    // Restart daemon AGAIN and send ask #2 -> prefix is already `confirmed` and MUST NOT repeat!
    sb.stop_daemon();
    let after_restart_2 = sb.run_with_stdin(
        &["ask", "restart-child", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-lead"),
        ],
        "second post-restart ask",
    );
    assert!(after_restart_2.status.success());
    let second_post_deliv: Value = serde_json::from_str(
        fs::read_to_string(sb.mock_state.join("deliveries"))
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    let second_post_text = second_post_deliv["text"].as_str().unwrap();
    assert!(second_post_text.contains("second post-restart ask"));
    assert!(
        !second_post_text.contains(&"P".repeat(100)),
        "confirmed first_prompt_prefix must NEVER repeat on ask #2 or subsequent restart"
    );

    //    (b) Crash mid-ask (`first_prompt_prefix` in `sending`) -> startup recovery marks `unknown`
    //        and subsequent ask MUST NOT replay the prefix!
    let sp_mid = sb
        .cmd(&[
            "spawn",
            "--preset",
            "big_prefix",
            "--cwd",
            "/tmp",
            "--full-name",
            "mid-crash-child",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_mid.status.success());
    let mid_doc: Value = serde_json::from_slice(&sp_mid.stdout).unwrap();
    let mid_child_id = mid_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.stop_daemon();
    {
        let mut store = Store::open(&sb.state_dir, 0).unwrap();
        assert!(
            store
                .claim_after_start_sending(&mid_child_id, AfterStartMode::FirstPromptPrefix, 1_000)
                .unwrap()
        );
    }
    let after_mid_crash = sb.run_with_stdin(
        &["ask", "mid-crash-child", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-lead"),
        ],
        "after-crash-body-only",
    );
    assert!(after_mid_crash.status.success());
    let mid_deliv: Value = serde_json::from_str(
        fs::read_to_string(sb.mock_state.join("deliveries"))
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    let mid_text = mid_deliv["text"].as_str().unwrap();
    assert!(mid_text.contains("after-crash-body-only"));
    assert!(
        !mid_text.contains(&"P".repeat(100)),
        "in-flight sending prefix recovered to unknown must NOT re-fire after crash"
    );
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let rec = store
            .get_after_start_state(&mid_child_id, AfterStartMode::FirstPromptPrefix)
            .unwrap()
            .unwrap();
        assert_eq!(rec.state, AfterStartState::Unknown);
    }

    sb.stop_daemon();
}

#[test]
fn verified_codex_update_skip_vs_unverified_and_strict_security_blocking_dual_host() {
    // --- A. herdr (`supports_screen_ansi = true`) ---
    let sb = ReadinessSandbox::new();
    sb.install_mock_herdr();
    sb.install_dummy_cli("codex", "codex-cli 0.177.3");
    sb.seed_herdr_parent();

    // 1. Verified Codex 0.177.3 + Update dialog -> exact keys ["down", "enter"] sent ONCE -> Ready!
    fs::write(sb.mock_state.join("screen"), CODEX_UPDATE_DIALOG).unwrap();
    fs::write(sb.mock_state.join("screen_after_keys"), CODEX_EMPTY_ANSI).unwrap();
    fs::write(sb.mock_state.join("status_after_keys"), "idle").unwrap();
    fs::write(sb.mock_state.join("start_not_ready"), "1").unwrap();

    let sp_ok = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "codex-skip-ok",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_ok.status.success());
    let ok_doc: Value = serde_json::from_slice(&sp_ok.stdout).unwrap();
    assert_eq!(ok_doc["data"]["readiness"], "ready");
    assert_eq!(ok_doc["data"]["update_dialog_skipped"], true);
    let keys_log = fs::read_to_string(sb.mock_state.join("send_keys.log")).unwrap();
    assert_eq!(keys_log.lines().count(), 1);
    assert!(keys_log.contains("down enter"));

    // 2. If a DirectoryTrust prompt appears right after Skip -> stays `blocked` (`directory_trust`), ZERO extra keys!
    let _ = fs::remove_file(sb.mock_state.join("send_keys.log"));
    fs::write(sb.mock_state.join("screen"), CODEX_UPDATE_DIALOG).unwrap();
    fs::write(
        sb.mock_state.join("screen_after_keys"),
        "Do you trust the files in this folder?\n› 1. Yes, proceed\n  2. No, exit\n",
    )
    .unwrap();
    let sp_chain = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "codex-trust-after",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_chain.status.success());
    let chain_doc: Value = serde_json::from_slice(&sp_chain.stdout).unwrap();
    assert_eq!(chain_doc["data"]["readiness"], "blocked");
    assert_eq!(chain_doc["data"]["blocking_prompt"], "directory_trust");
    assert_eq!(chain_doc["data"]["update_dialog_skipped"], true);
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("send_keys.log"))
            .unwrap()
            .lines()
            .count(),
        1,
        "must NEVER touch DirectoryTrust after skipping Update"
    );

    // 2b. MUST-FIX #4: If post-skip `agent read` fails, MUST stay `blocked` and MUST NOT report
    //     `update_dialog_skipped = true` or clear `launch_blocked`!
    let _ = fs::remove_file(sb.mock_state.join("send_keys.log"));
    fs::write(sb.mock_state.join("screen"), CODEX_UPDATE_DIALOG).unwrap();
    fs::write(sb.mock_state.join("fail_read_after_keys"), "1").unwrap();
    let sp_read_fail = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "codex-skip-read-fail",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_read_fail.status.success());
    let rf_doc: Value = serde_json::from_slice(&sp_read_fail.stdout).unwrap();
    assert_eq!(
        rf_doc["data"]["readiness"], "blocked",
        "post-skip read failure must stay blocked: {rf_doc}"
    );
    assert!(
        rf_doc["data"]["update_dialog_skipped"].is_null()
            || rf_doc["data"]["update_dialog_skipped"] == false,
        "post-skip read failure must NOT claim update_dialog_skipped=true: {rf_doc}"
    );
    let _ = fs::remove_file(sb.mock_state.join("read_fail_now"));

    // 3. Login, DirectoryTrust, Hook, Approval dialogs (including a stale "Update available"
    //    banner above an active approval dialog!) -> ZERO keys sent, ALWAYS `blocked`!
    fs::remove_file(sb.mock_state.join("start_not_ready")).unwrap();
    for (name, screen_txt, expected_kind) in [
        (
            "blk-login",
            "Please sign in to continue.\nOpen this URL in your browser.\n",
            "login",
        ),
        (
            "blk-trust",
            "Do you trust the files in this folder?\n› 1. Yes, proceed\n  2. No, exit\n",
            "directory_trust",
        ),
        (
            "blk-codex-folder-access",
            "  Folder access\n  /workspace/untrusted-git\n\n  Trust this folder? Codex can read, edit, and run files here, subject to your permission settings. Folder settings\n  can run code automatically, even without a model request. Continue only if you trust these files. Your trust\n  decision will be saved.\n\n› 1. Trust and continue\n  2. Back to Agent Command Center\n\n  enter continue · esc back · ⌃c quit\n",
            "directory_trust",
        ),
        (
            "blk-hook",
            "Pre-tool hook blocked execution.\nWaiting for hook confirmation.\n",
            "hook",
        ),
        (
            "blk-approval",
            "Do you want to run this command?\n› 1. Allow once\n  2. Deny\n",
            "approval",
        ),
        (
            "blk-update-above-approval",
            "Update available! 0.177.3 -> 0.178.0\nDo you want to run this command?\n› 1. Allow once\n  2. Skip\n",
            "approval",
        ),
    ] {
        let _ = fs::remove_file(sb.mock_state.join("send_keys.log"));
        fs::write(sb.mock_state.join("screen"), screen_txt).unwrap();
        let out = sb
            .cmd(&[
                "spawn",
                "codex",
                "--cwd",
                "/tmp",
                "--full-name",
                name,
                "--json",
            ])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("CODEX_THREAD_ID", "uuid-lead")
            .output()
            .unwrap();
        assert!(out.status.success());
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["data"]["readiness"], "blocked", "case {name}");
        assert_eq!(doc["data"]["blocking_prompt"], expected_kind, "case {name}");
        assert!(
            !sb.mock_state.join("send_keys.log").exists(),
            "MUST send 0 keys for security prompt {name}"
        );
    }

    // 4. Unverified Codex 0.178.0 + Update dialog -> ZERO keys sent, stays `blocked`!
    let _ = fs::remove_file(sb.mock_state.join("send_keys.log"));
    sb.install_dummy_cli("codex", "codex-cli 0.178.0");
    fs::write(sb.mock_state.join("screen"), CODEX_UPDATE_DIALOG).unwrap();
    let sp_unv = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "codex-unv-ver",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_unv.status.success());
    let unv_doc: Value = serde_json::from_slice(&sp_unv.stdout).unwrap();
    assert_eq!(unv_doc["data"]["readiness"], "blocked");
    assert_eq!(unv_doc["data"]["blocking_prompt"], "update");
    assert!(!sb.mock_state.join("send_keys.log").exists());

    sb.stop_daemon();

    // --- B. hc (`supports_screen_ansi = false`) ---
    let sb_hc = ReadinessSandbox::new();
    sb_hc.install_mock_hc();
    sb_hc.install_dummy_cli("codex", "codex-cli 0.177.3");
    sb_hc.seed_hc_parent();

    // Verified Codex 0.177.3 update skip on `hc` -> sends `down enter`, clears to plain blank prompt -> Ready!
    fs::write(sb_hc.mock_state.join("hc_spawn_state"), "blocked").unwrap();
    fs::write(sb_hc.mock_state.join("hc_screen"), CODEX_UPDATE_DIALOG).unwrap();
    fs::write(
        sb_hc.mock_state.join("hc_screen_after_keys"),
        "────────────────────────────────────────\n› \n────────────────────────────────────────\n  ? for shortcuts\n",
    )
    .unwrap();
    fs::write(sb_hc.mock_state.join("hc_status_after_keys"), "idle").unwrap();

    let sp_hc = sb_hc
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-codex-skip",
            "--json",
        ])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(sp_hc.status.success());
    let hc_doc: Value = serde_json::from_slice(&sp_hc.stdout).unwrap();
    assert_eq!(hc_doc["data"]["readiness"], "ready");
    assert_eq!(hc_doc["data"]["update_dialog_skipped"], true);
    let hc_keys = fs::read_to_string(sb_hc.mock_state.join("hc_keys.log")).unwrap();
    assert_eq!(hc_keys.lines().count(), 1);
    assert!(hc_keys.contains("down enter"));

    // Plain-text placeholder on `hc` (`supports_screen_ansi = false`) MUST fail closed as `unknown`!
    fs::write(sb_hc.mock_state.join("hc_spawn_state"), "idle").unwrap();
    fs::write(
        sb_hc.mock_state.join("hc_screen"),
        "────────────────────────────────────────\n› Ask Codex to do anything\n────────────────────────────────────────\n  ? for shortcuts\n",
    )
    .unwrap();
    let sp_hc_ph = sb_hc
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-plain-ph",
            "--json",
        ])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(sp_hc_ph.status.success());
    let hc_ph_doc: Value = serde_json::from_slice(&sp_hc_ph.stdout).unwrap();
    assert_eq!(hc_ph_doc["data"]["readiness"], "unknown");
    assert_eq!(hc_ph_doc["data"]["input_state"], "unknown");
    assert_eq!(
        hc_ph_doc["data"]["identity_stage"],
        "identity_verified_not_ready"
    );

    sb_hc.stop_daemon();
}

#[test]
fn brief_idle_flip_agy_swarm_pane_busy_retry_and_zero_screen_persistence() {
    let sb = ReadinessSandbox::new();
    sb.install_mock_herdr();
    sb.seed_herdr_parent();

    // 1. `agy` native subagent / Swarm active indicator -> `working` + `background_working = true`!
    fs::write(
        sb.mock_state.join("screen"),
        "  Swarm running (2 workers active · esc to stop)\n────────────────────────────────────────\n❯ \n────────────────────────────────────────\n",
    )
    .unwrap();
    let sp_sw = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "swarm-busy",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_sw.status.success());
    let sw_doc: Value = serde_json::from_slice(&sp_sw.stdout).unwrap();
    assert_eq!(sw_doc["data"]["readiness"], "working");
    assert_eq!(sw_doc["data"]["background_working"], true);

    // 2. Brief idle confirmation catches delayed DirectoryTrust prompt appearing 20ms after idle!
    fs::write(sb.mock_state.join("screen"), CODEX_EMPTY_ANSI).unwrap();
    fs::write(sb.mock_state.join("flip_on_second_get"), "trust").unwrap();
    let sp_flip = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "flip-trust",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(sp_flip.status.success());
    let flip_doc: Value = serde_json::from_slice(&sp_flip.stdout).unwrap();
    assert_eq!(flip_doc["data"]["readiness"], "blocked");
    assert_eq!(flip_doc["data"]["blocking_prompt"], "directory_trust");
    fs::remove_file(sb.mock_state.join("flip_on_second_get")).unwrap();

    // 3. Immediate exit on `herdr` with canary secret on screen -> `target_gone` (exit 6), ZERO
    //    screen canary leaked anywhere in stdout, stderr, SQLite, WAL, or logs!
    let canary = "PM24_SECRET_SCREEN_CANARY_8842";
    fs::write(
        sb.mock_state.join("screen"),
        format!("fatal auth error: {canary}\n"),
    )
    .unwrap();
    fs::write(sb.mock_state.join("start_exits_immediately"), "1").unwrap();
    let sp_exit = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "exit-fast",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert_eq!(sp_exit.status.code(), Some(6));
    let exit_stdout = String::from_utf8_lossy(&sp_exit.stdout);
    let exit_stderr = String::from_utf8_lossy(&sp_exit.stderr);
    assert!(!exit_stdout.contains(canary));
    assert!(!exit_stderr.contains(canary));
    for entry in fs::read_dir(&sb.state_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            let bytes = fs::read(&p).unwrap();
            assert!(
                !bytes.windows(canary.len()).any(|w| w == canary.as_bytes()),
                "screen canary leaked into persisted file {}",
                p.display()
            );
        }
    }
    fs::remove_file(sb.mock_state.join("start_exits_immediately")).unwrap();

    // 4. MUST-FIX #1: `herdr` `agent_pane_busy` bounded retry ONLY when provably not started via
    //    real herdr 0.9.5 `pane get` (NO `foreground_process`!) + `pane process-info --pane` shell proof!
    fs::write(sb.mock_state.join("screen"), CODEX_EMPTY_ANSI).unwrap();
    fs::write(sb.mock_state.join("pane_busy_fail_count"), "2").unwrap();
    let _ = fs::remove_file(sb.mock_state.join("start_invocations.jsonl"));
    let _ = fs::remove_file(sb.mock_state.join("send_keys.log"));
    let sp_retry = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "busy-retry-ok",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(
        sp_retry.status.success(),
        "provably unstarted pane_busy must succeed on retry: {}",
        String::from_utf8_lossy(&sp_retry.stdout)
    );
    let retry_starts = fs::read_to_string(sb.mock_state.join("start_invocations.jsonl"))
        .unwrap()
        .lines()
        .count();
    assert_eq!(retry_starts, 3, "expected 2 retries + 1 succeeding start");
    assert!(
        !sb.mock_state.join("send_keys.log").exists(),
        "agent_pane_busy retry must NEVER send blind Enter or keys"
    );

    // 5a. `herdr` `agent_pane_busy` when an agent is ALREADY present in `agent get` -> 0 retries,
    //     fails closed with `operation_unknown` (`retry_safe = false`)!
    let _ = fs::remove_file(sb.mock_state.join("start_invocations.jsonl"));
    fs::write(sb.mock_state.join("pane_busy_fail_count"), "3").unwrap();
    fs::write(sb.mock_state.join("pane_busy_inject_existing_agent"), "1").unwrap();
    let sp_no_retry = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "busy-already-running",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert_eq!(sp_no_retry.status.code(), Some(7));
    let nr_doc: Value = serde_json::from_slice(&sp_no_retry.stdout).unwrap();
    assert_eq!(nr_doc["error"]["code"], "operation_unknown");
    assert_eq!(nr_doc["error"]["retry_safe"], false);
    let nr_starts = fs::read_to_string(sb.mock_state.join("start_invocations.jsonl"))
        .unwrap()
        .lines()
        .count();
    assert_eq!(
        nr_starts, 1,
        "MUST NOT retry agent start when an agent is already present in the pane"
    );
    fs::remove_file(sb.mock_state.join("pane_busy_inject_existing_agent")).unwrap();

    // 5b. MUST-FIX #1: real herdr 0.9.5 `PaneInfo` with `agent: null, display_agent: "codex",
    //     agent_status: "working"` (no `foreground_process`) -> 0 retries (`operation_unknown`)!
    let _ = fs::remove_file(sb.mock_state.join("start_invocations.jsonl"));
    fs::write(sb.mock_state.join("pane_busy_fail_count"), "3").unwrap();
    fs::write(
        sb.mock_state.join("pane_info_override"),
        json!({
            "result": {
                "pane": {
                    "pane_id": "w1:p99",
                    "workspace_id": "ws1",
                    "agent": null,
                    "display_agent": "codex",
                    "agent_session": null,
                    "agent_status": "working"
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let sp_real_busy = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "busy-display-agent",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert_eq!(sp_real_busy.status.code(), Some(7));
    let rb_doc: Value = serde_json::from_slice(&sp_real_busy.stdout).unwrap();
    assert_eq!(rb_doc["error"]["code"], "operation_unknown");
    assert_eq!(rb_doc["error"]["retry_safe"], false);
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("start_invocations.jsonl"))
            .unwrap()
            .lines()
            .count(),
        1,
        "real herdr 0.9.5 PaneInfo with display_agent/agent_status=working must execute 0 retries"
    );
    fs::remove_file(sb.mock_state.join("pane_info_override")).unwrap();

    // 5c. MUST-FIX #1: real herdr 0.9.5 `PaneInfo` (no `foreground_process`) + `pane process-info`
    //     unavailable -> MUST fail closed (`CannotVerify`, 0 retries, `retry_safe = false`)!
    let _ = fs::remove_file(sb.mock_state.join("start_invocations.jsonl"));
    fs::write(sb.mock_state.join("pane_busy_fail_count"), "3").unwrap();
    fs::write(sb.mock_state.join("process_info_fail"), "1").unwrap();
    let sp_no_pinfo = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "busy-no-proc-info",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-lead")
        .output()
        .unwrap();
    assert!(!sp_no_pinfo.status.success());
    let np_doc: Value = serde_json::from_slice(&sp_no_pinfo.stdout).unwrap();
    assert_eq!(np_doc["error"]["retry_safe"], false);
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("start_invocations.jsonl"))
            .unwrap()
            .lines()
            .count(),
        1,
        "missing process-info without foreground_process must fail closed with 0 retries"
    );
    fs::remove_file(sb.mock_state.join("process_info_fail")).unwrap();

    sb.stop_daemon();
}
