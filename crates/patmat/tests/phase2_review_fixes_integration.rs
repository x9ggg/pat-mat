//! Cross-ticket regression integration tests for Phase 2 Code Review MUST-FIX items (MF-1..MF-5).
//!
//! - MF-1: `PromptRegistry` invalidation on turn transitions/termination + `turn_state` gating
//!   (`peek -> stop --abandon -> answer`, `stop(stopping) -> peek`, `reply`/`steer`/`dismiss`/`release_reservation`).
//! - MF-2: Immediate compact progress projection sync in `spawn` (Turn 1), `stop`, `steer`, `reply`,
//!   plus accurate `waiting_on = user` projection on `requires_human` and `AnswerStatus::Unknown`.
//! - MF-3: `get_result --wait` releasing `spawn_reservations` on confirmed exit (`TargetNotFound`)
//!   and confirmed same-pane replacement (`!same_inc`).
//! - MF-4: Unbound `spawn_reservations` single-layer isolation across `peek`, `ask`, `tell`, `me`
//!   (strictly zero SQLite writes & zero host writes), and `who`.
//! - MF-5: Centralized `handlers/mod.rs` security boundary rejecting `ClientKind::ManageCli` and
//!   `ClientKind::ManageMcp` on all ordinary collaboration & sub-agent lifecycle RPCs.

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use patmat_proto::{MAX_FRAME_BYTES, PROTO_VERSION, read_frame, write_frame};
use serde_json::{Value, json};
use tempfile::TempDir;

struct ReviewFixSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    config_dir: PathBuf,
    socket_path: PathBuf,
}

impl ReviewFixSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pmrf-")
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

    #[allow(dead_code)]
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

    fn raw_ipc_call(&self, client_kind: &str, method: &str, params: Value) -> Value {
        let stream = UnixStream::connect(&self.socket_path).expect("connect daemon socket");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = BufWriter::new(stream);
        let hello = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hello",
            "params": {
                "proto": PROTO_VERSION,
                "client_version": "0.1.0",
                "client_kind": client_kind
            }
        });
        write_frame(&mut writer, &serde_json::to_vec(&hello).unwrap()).unwrap();
        let hello_raw = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
        let hello_resp: Value = serde_json::from_slice(&hello_raw).unwrap();
        assert!(
            hello_resp.get("result").is_some(),
            "hello failed for {client_kind}: {hello_resp}"
        );

        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": method,
            "params": params
        });
        write_frame(&mut writer, &serde_json::to_vec(&req).unwrap()).unwrap();
        let resp_raw = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
        serde_json::from_slice(&resp_raw).unwrap()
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
        target=$1; shift
        read_lines=""
        while [ $# -gt 0 ]; do
          case "$1" in
            --lines) read_lines=$2; shift 2 ;;
            *) shift ;;
          esac
        done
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
        printf '%s %s\n' "$target" "$*" >>"$state/herdr_send_keys.log"
        if [ "$*" = "ctrl+c" ]; then
          printf '%s\n' "$target" >>"$state/interrupts.log"
          if [ ! -f "$state/ignore_interrupt_${target}" ]; then
            tmp=$(mktemp)
            jq --arg p "$target" \
              '.result.agents |= map(if .pane_id == $p then .agent_status = "idle" | .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' \
              "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
          fi
          printf '{"result":{"ok":true}}\n'
          exit 0
        fi
        if [ -f "$state/screen_after_keys_${target}" ]; then
          cp "$state/screen_after_keys_${target}" "$state/screen_${target}"
          rm -f "$state/screen_after_keys_${target}"
        fi
        if [ -f "$state/status_after_keys_${target}" ]; then
          st=$(cat "$state/status_after_keys_${target}")
          tmp=$(mktemp)
          jq --arg p "$target" --arg st "$st" \
            '.result.agents |= map(if .pane_id == $p then .agent_status = $st | .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' \
            "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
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
        tab_id="tab-${seq}"
        if [ -f "$state/tab_for_${pane}" ]; then
          tab_id=$(cat "$state/tab_for_${pane}")
        fi
        sess_val="sess-${pane}-${name}-${seq}"
        tmp=$(mktemp)
        jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg sv "$sess_val" \
          '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, terminal_id:("term_" + $p + "_" + $sv), state_change_seq:1, agent_session:{agent:$k, source:("herdr:" + $k), kind:"id", value:$sv}, tokens:{}}]' \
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
              tmp2=$(mktemp)
              jq --arg p "$pane" --arg k "$k" --arg v "$v" \
                '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp2"
              mv "$tmp2" "$tmp"
              shift 2
              ;;
            --clear-token)
              k=$2
              tmp2=$(mktemp)
              jq --arg p "$pane" --arg k "$k" \
                '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) | del(.[$k])) else . end)' "$tmp" >"$tmp2"
              mv "$tmp2" "$tmp"
              shift 2
              ;;
            --source) shift 2 ;;
            *) shift ;;
          esac
        done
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

    fn seed_herdr_peers(&self) {
        fs::write(
            self.mock_state.join("agents.json"),
            serde_json::to_string_pretty(&json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p1",
                            "name": "lead",
                            "agent": "claude",
                            "agent_status": "working",
                            "cwd": "/tmp/lead",
                            "tab_id": "tab-1",
                            "terminal_id": "term_lead",
                            "state_change_seq": 1,
                            "agent_session": {
                                "agent": "claude",
                                "source": "herdr:claude",
                                "kind": "id",
                                "value": "sess-lead-1"
                            },
                            "tokens": {"name": "lead", "short": "主控", "role": "coordinator"}
                        },
                        {
                            "pane_id": "w1:p2",
                            "name": "peer",
                            "agent": "codex",
                            "agent_status": "idle",
                            "cwd": "/tmp/peer",
                            "tab_id": "tab-2",
                            "terminal_id": "term_peer",
                            "state_change_seq": 1,
                            "agent_session": {
                                "agent": "codex",
                                "source": "herdr:codex",
                                "kind": "id",
                                "value": "sess-peer-1"
                            },
                            "tokens": {"name": "peer", "short": "同事", "role": "reviewer"}
                        }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn stop_daemon(&self) {
        if self.socket_path.exists() {
            let _ = self.run_no_stdin(&["daemon", "stop"], &[]);
        }
    }
}

impl Drop for ReviewFixSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn write_exec(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn parse_stdout_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(text.trim()).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}):\nstdout={text}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

impl ReviewFixSandbox {
    fn set_herdr_status(&self, pane: &str, status: &str, bump_seq: bool) {
        let path = self.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == pane {
                a["agent_status"] = json!(status);
                if bump_seq {
                    let cur = a["state_change_seq"].as_i64().unwrap_or(0);
                    a["state_change_seq"] = json!(cur + 1);
                }
            }
        }
        fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    }

    fn remove_herdr_agent(&self, pane: &str) {
        let path = self.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        doc["result"]["agents"]
            .as_array_mut()
            .unwrap()
            .retain(|a| a["pane_id"] != pane);
        fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    }

    fn replace_herdr_agent_incarnation(&self, pane: &str, new_session_val: &str) {
        let path = self.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == pane {
                a["agent_session"]["value"] = json!(new_session_val);
                a["terminal_id"] = json!(format!("term_replaced_{new_session_val}"));
                let cur = a["state_change_seq"].as_i64().unwrap_or(0);
                a["state_change_seq"] = json!(cur + 1);
            }
        }
        fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    }
}

#[test]
fn mf5_management_clients_centrally_blocked_on_ordinary_and_subagent_rpcs() {
    let sb = ReviewFixSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_dummy_cli("codex");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();

    // Start the daemon via an ordinary `who` call, then clear `herdr.log` so any host call
    // triggered by a rejected management RPC is immediately detectable.
    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let boot = sb.run_no_stdin(&["who", "--json"], &lead);
    assert_eq!(
        boot.status.code(),
        Some(0),
        "boot who failed: stdout={} stderr={}",
        String::from_utf8_lossy(&boot.stdout),
        String::from_utf8_lossy(&boot.stderr)
    );
    fs::write(sb.mock_state.join("herdr.log"), "").unwrap();

    let forged_caller = json!({"host": "herdr", "pane_id": "w1:p1"});
    let forbidden_calls: Vec<(&str, Value)> = vec![
        (
            "spawn",
            json!({
                "operation_id": "op_11111111111111111111111111111111",
                "caller": forged_caller,
                "args": {"kind": "claude", "full_name": "forged-child", "cwd": "/tmp", "no_prompt": true}
            }),
        ),
        (
            "dismiss",
            json!({
                "operation_id": "op_22222222222222222222222222222222",
                "caller": forged_caller,
                "args": {"target": "peer", "force": true}
            }),
        ),
        (
            "release_reservation",
            json!({
                "operation_id": "op_33333333333333333333333333333333",
                "caller": forged_caller,
                "args": {"reservation_id": "res_00000000000000000000000000000000", "force": true}
            }),
        ),
        (
            "ask",
            json!({
                "operation_id": "op_44444444444444444444444444444444",
                "caller": forged_caller,
                "args": {"to": "peer", "body": "forged ask"}
            }),
        ),
        (
            "tell",
            json!({
                "operation_id": "op_55555555555555555555555555555555",
                "caller": forged_caller,
                "args": {"to": "peer", "body": "forged tell"}
            }),
        ),
        (
            "reply",
            json!({
                "operation_id": "op_66666666666666666666666666666666",
                "caller": forged_caller,
                "args": {"re": "ask_00000000000000000000000000000000", "body": "forged reply"}
            }),
        ),
        (
            "card",
            json!({
                "operation_id": "op_77777777777777777777777777777777",
                "caller": forged_caller,
                "args": {"name": "hacked"}
            }),
        ),
        ("who", json!({"caller": forged_caller, "args": {}})),
        ("me", json!({"caller": forged_caller, "args": {}})),
        (
            "peek",
            json!({"caller": forged_caller, "args": {"child": "peer", "lines": 10}}),
        ),
        (
            "answer",
            json!({
                "operation_id": "op_88888888888888888888888888888888",
                "caller": forged_caller,
                "args": {"child": "peer", "prompt_id": "prm_00000000000000000000000000000000", "choice": "1"}
            }),
        ),
        (
            "steer",
            json!({
                "operation_id": "op_99999999999999999999999999999999",
                "caller": forged_caller,
                "args": {"child": "peer", "body": "forged steer"}
            }),
        ),
        (
            "stop",
            json!({
                "operation_id": "op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "caller": forged_caller,
                "args": {"child": "peer"}
            }),
        ),
        ("presets", json!({"caller": forged_caller, "args": {}})),
        ("daemon_stop", json!({})),
    ];

    for client_kind in &["manage_cli", "manage_mcp"] {
        for (method, params) in &forbidden_calls {
            let resp = sb.raw_ipc_call(client_kind, method, params.clone());
            assert!(
                resp.get("result").is_none(),
                "{client_kind} calling {method} MUST fail closed, got: {resp}"
            );
            assert_eq!(
                resp["error"]["data"]["code"], "not_authorized",
                "{client_kind} calling {method} must return not_authorized, got: {resp}"
            );
            assert_eq!(
                resp["error"]["data"]["exit_code"], 9,
                "{client_kind} calling {method} must return exit 9, got: {resp}"
            );
            assert_eq!(
                resp["error"]["data"]["stage"], "auth",
                "{client_kind} calling {method} must fail at stage=auth, got: {resp}"
            );
        }

        // Allowed management/read-only control methods remain reachable.
        let status_resp = sb.raw_ipc_call(client_kind, "daemon_status", json!({}));
        assert!(
            status_resp.get("result").is_some(),
            "{client_kind} daemon_status should remain allowed: {status_resp}"
        );
        let ping_resp = sb.raw_ipc_call(client_kind, "ping", json!({}));
        assert!(
            ping_resp.get("result").is_some(),
            "{client_kind} ping should remain allowed: {ping_resp}"
        );
    }

    // Zero host invocations across all forbidden management calls!
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("herdr.log"))
            .unwrap()
            .trim(),
        "",
        "forbidden management RPCs MUST execute ZERO host calls"
    );
}

#[test]
fn mf3_get_result_releases_spawn_reservation_on_confirmed_exit_and_same_pane_replacement() {
    let sb = ReviewFixSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_dummy_cli("codex");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();

    // Tight concurrency limit = 1 so any leaked reservation IMMEDIATELY blocks the next spawn.
    fs::write(
        sb.config_dir.join("config.toml"),
        "[concurrency]\nmax_per_parent = 1\nmax_global = 1\n",
    )
    .unwrap();

    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    // --- Part A: Confirmed exit (`TargetNotFound`) observed by `result --wait` ---
    let sp1 = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "res-exit",
            "--cwd",
            "/tmp",
            "--prompt",
            "Work before exiting.",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        sp1.status.code(),
        Some(0),
        "spawn 1 failed: {} {}",
        String::from_utf8_lossy(&sp1.stdout),
        String::from_utf8_lossy(&sp1.stderr)
    );
    let sp1_json = parse_stdout_json(&sp1);
    let pane1 = sp1_json["data"]["pane_id"].as_str().unwrap().to_string();
    let ask1 = sp1_json["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Child 1 disappears from host (`TargetNotFound`).
    sb.remove_herdr_agent(&pane1);

    let res1 = sb.run_no_stdin(&["result", &ask1, "--wait", "2", "--json"], &lead);
    let res1_json = parse_stdout_json(&res1);
    assert_eq!(res1_json["data"]["turn_state"], "closed");
    assert_eq!(res1_json["data"]["terminal_outcome"], "exited");

    let orphans_after_exit =
        parse_stdout_json(&sb.run_no_stdin(&["who", "--orphans", "--json"], &lead));
    assert_eq!(
        orphans_after_exit["data"]["capacity"]["global_used"], 0,
        "confirmed exit via get_result MUST release spawn_reservation: {orphans_after_exit}"
    );
    assert_eq!(
        orphans_after_exit["data"]["capacity"]["orphan_count"], 0,
        "confirmed exit via get_result MUST NOT leave an orphan reservation: {orphans_after_exit}"
    );
    assert_eq!(
        orphans_after_exit["data"]
            .get("orphan_reservations")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        0
    );

    // --- Part B: Confirmed same-pane replacement (`!same_inc`) observed by `result --wait` ---
    let sp2 = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "res-replace",
            "--cwd",
            "/tmp",
            "--prompt",
            "Work before same-pane replacement.",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        sp2.status.code(),
        Some(0),
        "spawn 2 MUST succeed after Part A released quota: {} {}",
        String::from_utf8_lossy(&sp2.stdout),
        String::from_utf8_lossy(&sp2.stderr)
    );
    let sp2_json = parse_stdout_json(&sp2);
    let pane2 = sp2_json["data"]["pane_id"].as_str().unwrap().to_string();
    let ask2 = sp2_json["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Replace the incarnation on the SAME pane without removing the pane!
    sb.replace_herdr_agent_incarnation(&pane2, "sess-new-unrelated-incarnation");

    let res2 = sb.run_no_stdin(&["result", &ask2, "--wait", "2", "--json"], &lead);
    let res2_json = parse_stdout_json(&res2);
    assert_eq!(res2_json["data"]["turn_state"], "closed");
    assert_eq!(res2_json["data"]["terminal_outcome"], "exited");

    let orphans_after_replace =
        parse_stdout_json(&sb.run_no_stdin(&["who", "--orphans", "--json"], &lead));
    assert_eq!(
        orphans_after_replace["data"]["capacity"]["global_used"], 0,
        "confirmed same-pane replacement via get_result MUST release spawn_reservation: {orphans_after_replace}"
    );
    assert_eq!(
        orphans_after_replace["data"]["capacity"]["orphan_count"], 0,
        "confirmed same-pane replacement via get_result MUST NOT leave stuck orphan: {orphans_after_replace}"
    );
    assert_eq!(
        orphans_after_replace["data"]
            .get("orphan_reservations")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        0
    );

    // Proving quota is genuinely usable again: spawn 3 succeeds immediately.
    let sp3 = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "res-after",
            "--cwd",
            "/tmp",
            "--no-prompt",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        sp3.status.code(),
        Some(0),
        "spawn 3 MUST succeed after Part B released quota: {} {}",
        String::from_utf8_lossy(&sp3.stdout),
        String::from_utf8_lossy(&sp3.stderr)
    );
}

#[test]
fn mf1_prompt_registry_invalidates_on_turn_transitions_and_gates_turn_state() {
    let sb = ReviewFixSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_dummy_cli("codex");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();

    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let approval_screen = concat!(
        "Do you want to run `cargo test`?\n",
        "› 1. Allow once\n",
        "  2. Allow for this session\n",
        "Enter to select · Esc to cancel\n"
    );

    // Spawn child with Turn 1 active.
    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "mf1-child",
            "--cwd",
            "/tmp",
            "--prompt",
            "Turn 1 task.",
            "--json",
        ],
        &lead,
    );
    assert_eq!(sp.status.code(), Some(0));
    let sp_json = parse_stdout_json(&sp);
    let pane = sp_json["data"]["pane_id"].as_str().unwrap().to_string();

    let count_dialog_key_sends = || -> usize {
        fs::read_to_string(sb.mock_state.join("herdr_send_keys.log"))
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.ends_with(" ctrl+c"))
            .count()
    };

    // --- Case 1: `peek -> stop --turn 1 --abandon -> answer(old prompt_id)` MUST fail closed with ZERO keys ---
    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        approval_screen,
    )
    .unwrap();

    let pk1 = parse_stdout_json(&sb.run_no_stdin(&["peek", "mf1-child", "--json"], &lead));
    let p1 = pk1["data"]["blocking"]["prompt_id"]
        .as_str()
        .expect("Turn 1 active approval must issue prompt_id")
        .to_string();

    // Abandon Turn 1 without sending ctrl+c: screen & host_seq remain UNCHANGED!
    let ab1 = sb.run_no_stdin(
        &["stop", "mf1-child", "--turn", "1", "--abandon", "--json"],
        &lead,
    );
    assert_eq!(ab1.status.code(), Some(0));
    let ab1_json = parse_stdout_json(&ab1);
    assert_eq!(ab1_json["data"]["turn_state"], "closed");
    assert_eq!(ab1_json["data"]["terminal_outcome"], "abandoned");

    let ans_after_abandon = sb.run_no_stdin(
        &[
            "answer",
            "mf1-child",
            "--prompt-id",
            &p1,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        ans_after_abandon.status.code(),
        Some(11),
        "answer after stop --abandon MUST fail closed with exit 11: stdout={} stderr={}",
        String::from_utf8_lossy(&ans_after_abandon.stdout),
        String::from_utf8_lossy(&ans_after_abandon.stderr)
    );
    assert_eq!(
        parse_stdout_json(&ans_after_abandon)["error"]["code"],
        "operation_conflict"
    );
    assert_eq!(
        count_dialog_key_sends(),
        0,
        "answer after stop --abandon MUST send ZERO dialog keys"
    );

    // Peek on a closed(abandoned) turn MUST NOT issue a new prompt_id!
    let pk_closed = parse_stdout_json(&sb.run_no_stdin(&["peek", "mf1-child", "--json"], &lead));
    assert_eq!(pk_closed["data"]["blocking"]["parent_answerable"], false);
    assert!(
        pk_closed["data"]["blocking"]
            .get("prompt_id")
            .is_none_or(Value::is_null),
        "closed turn MUST NOT issue prompt_id: {pk_closed}"
    );

    // --- Case 2: `stop(stopping) -> peek(no prompt_id)` + old prompt_id rejected ---
    sb.set_herdr_status(&pane, "idle", true);
    fs::write(sb.mock_state.join(format!("screen_{pane}")), "› \n").unwrap();
    let ask2 = sb.run_with_stdin(&["ask", "mf1-child", "--json"], &lead, "Turn 2 task.\n");
    assert_eq!(ask2.status.code(), Some(0));

    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        approval_screen,
    )
    .unwrap();
    let pk2 = parse_stdout_json(&sb.run_no_stdin(&["peek", "mf1-child", "--json"], &lead));
    let p2 = pk2["data"]["blocking"]["prompt_id"]
        .as_str()
        .expect("Turn 2 active approval must issue prompt_id")
        .to_string();

    // Prevent ctrl+c from transitioning child to idle so `stop --timeout 1` leaves turn in `stopping`.
    fs::write(sb.mock_state.join(format!("ignore_interrupt_{pane}")), "1").unwrap();
    let st2 = sb.run_no_stdin(
        &[
            "stop",
            "mf1-child",
            "--turn",
            "2",
            "--timeout",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(st2.status.code(), Some(7));
    assert_eq!(parse_stdout_json(&st2)["data"]["turn_state"], "stopping");

    // Peek while `stopping` MUST NOT issue a `prompt_id`!
    let pk_stopping = parse_stdout_json(&sb.run_no_stdin(&["peek", "mf1-child", "--json"], &lead));
    assert_eq!(pk_stopping["data"]["turn_state"], "stopping");
    assert_eq!(pk_stopping["data"]["blocking"]["parent_answerable"], false);
    assert!(
        pk_stopping["data"]["blocking"]
            .get("prompt_id")
            .is_none_or(Value::is_null),
        "stopping turn MUST NOT issue prompt_id: {pk_stopping}"
    );

    // Answering with P2 while stopping MUST fail closed with ZERO dialog keys!
    let ans_stopping = sb.run_no_stdin(
        &[
            "answer",
            "mf1-child",
            "--prompt-id",
            &p2,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(ans_stopping.status.code(), Some(11));
    assert_eq!(count_dialog_key_sends(), 0);

    // Cleanly finish stopping Turn 2 so we can run Turn 3.
    let _ = fs::remove_file(sb.mock_state.join(format!("ignore_interrupt_{pane}")));
    let st2_done = sb.run_no_stdin(&["stop", "mf1-child", "--turn", "2", "--json"], &lead);
    assert_eq!(st2_done.status.code(), Some(0));

    // --- Case 3: `peek -> reply (closes turn) -> answer(old prompt_id)` rejected with ZERO keys ---
    fs::write(sb.mock_state.join(format!("screen_{pane}")), "› \n").unwrap();
    let ask3 = sb.run_with_stdin(&["ask", "mf1-child", "--json"], &lead, "Turn 3 task.\n");
    assert_eq!(ask3.status.code(), Some(0));
    let ask3_id = parse_stdout_json(&ask3)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        approval_screen,
    )
    .unwrap();
    let pk3 = parse_stdout_json(&sb.run_no_stdin(&["peek", "mf1-child", "--json"], &lead));
    let p3 = pk3["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();

    let child_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", pane.as_str())];
    let rep3 = sb.run_with_stdin(&["reply", &ask3_id], &child_env, "Turn 3 done.\n");
    assert_eq!(rep3.status.code(), Some(0));

    // Screen and host_seq are unchanged, yet Turn 3 is now `closed(answered)` -> MUST reject!
    let ans_after_reply = sb.run_no_stdin(
        &[
            "answer",
            "mf1-child",
            "--prompt-id",
            &p3,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(ans_after_reply.status.code(), Some(11));
    assert_eq!(count_dialog_key_sends(), 0);

    // --- Case 4: `peek -> steer -> answer(old prompt_id)` invalidated EVEN IF host_seq & screen match ---
    sb.set_herdr_status(&pane, "idle", true);
    fs::write(sb.mock_state.join(format!("screen_{pane}")), "› \n").unwrap();
    let ask4 = sb.run_with_stdin(&["ask", "mf1-child", "--json"], &lead, "Turn 4 task.\n");
    assert_eq!(ask4.status.code(), Some(0));

    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        approval_screen,
    )
    .unwrap();
    let agents_before_steer = fs::read_to_string(sb.mock_state.join("agents.json")).unwrap();
    let pk4 = parse_stdout_json(&sb.run_no_stdin(&["peek", "mf1-child", "--json"], &lead));
    let p4 = pk4["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Child transitions to working, parent sends steer, then simulate identical dialog + identical seq!
    sb.set_herdr_status(&pane, "working", false);
    let steer4 = sb.run_with_stdin(
        &["steer", "mf1-child", "--json"],
        &lead,
        "Focus on module B instead.\n",
    );
    assert_eq!(
        steer4.status.code(),
        Some(0),
        "steer failed: {} {}",
        String::from_utf8_lossy(&steer4.stdout),
        String::from_utf8_lossy(&steer4.stderr)
    );
    // Restore exact pre-steer agents.json (same state_change_seq & blocked status) and same screen:
    // ONLY PromptRegistry invalidation inside `steer.rs` prevents `p4` from succeeding!
    fs::write(sb.mock_state.join("agents.json"), &agents_before_steer).unwrap();
    let ans_after_steer = sb.run_no_stdin(
        &[
            "answer",
            "mf1-child",
            "--prompt-id",
            &p4,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        ans_after_steer.status.code(),
        Some(11),
        "answer with pre-steer prompt_id MUST fail closed (generation invalidated by steer): {} {}",
        String::from_utf8_lossy(&ans_after_steer.stdout),
        String::from_utf8_lossy(&ans_after_steer.stderr)
    );
    assert_eq!(
        parse_stdout_json(&ans_after_steer)["error"]["code"],
        "operation_conflict"
    );
    assert_eq!(count_dialog_key_sends(), 0);

    // --- Case 5: `peek -> dismiss` invalidates `PromptRegistry` and sends ZERO keys ---
    let sp_b = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "mf1-dismiss-child",
            "--cwd",
            "/tmp",
            "--prompt",
            "Dismiss target.",
            "--json",
        ],
        &lead,
    );
    assert_eq!(sp_b.status.code(), Some(0));
    let pane_b = parse_stdout_json(&sp_b)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_herdr_status(&pane_b, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane_b}")),
        approval_screen,
    )
    .unwrap();
    let pk_b = parse_stdout_json(&sb.run_no_stdin(&["peek", "mf1-dismiss-child", "--json"], &lead));
    let p_b = pk_b["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let dis_b = sb.run_no_stdin(
        &["dismiss", "mf1-dismiss-child", "--force", "--json"],
        &lead,
    );
    assert_eq!(dis_b.status.code(), Some(0));
    let ans_after_dismiss = sb.run_no_stdin(
        &[
            "answer",
            "mf1-dismiss-child",
            "--prompt-id",
            &p_b,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_ne!(ans_after_dismiss.status.code(), Some(0));
    assert_eq!(count_dialog_key_sends(), 0);

    // --- Case 6: `peek -> release_reservation --force` invalidates `PromptRegistry` ---
    let sp_c = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "mf1-res-child",
            "--cwd",
            "/tmp",
            "--prompt",
            "Reservation release target.",
            "--json",
        ],
        &lead,
    );
    assert_eq!(sp_c.status.code(), Some(0));
    let sp_c_json = parse_stdout_json(&sp_c);
    let pane_c = sp_c_json["data"]["pane_id"].as_str().unwrap().to_string();
    let res_c = sp_c_json["data"]["reservation_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_herdr_status(&pane_c, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane_c}")),
        approval_screen,
    )
    .unwrap();
    let pk_c = parse_stdout_json(&sb.run_no_stdin(&["peek", "mf1-res-child", "--json"], &lead));
    let p_c = pk_c["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    // Mark reservation `orphan` while child instance & host pane remain live with identical screen,
    // host_seq, and active Turn 1 — ONLY `reservations.rs`'s `observe_unblocked` invalidates `p_c`!
    {
        let mut store = patmat_store::Store::open(&sb.state_dir, 1_797_400_000_100).unwrap();
        store
            .mark_spawn_reservation_state(
                &res_c,
                patmat_store::SpawnReservationState::Orphan,
                Some(&pane_c),
                1_797_400_000_100,
            )
            .unwrap();
    }
    // Force-release the orphan reservation while pane remains live -> MUST invalidate `p_c`!
    let rel_c = sb.run_no_stdin(
        &["dismiss", "--reservation", &res_c, "--force", "--json"],
        &lead,
    );
    assert_eq!(
        rel_c.status.code(),
        Some(0),
        "force release_reservation failed: {} {}",
        String::from_utf8_lossy(&rel_c.stdout),
        String::from_utf8_lossy(&rel_c.stderr)
    );
    let ans_after_rel = sb.run_no_stdin(
        &[
            "answer",
            "mf1-res-child",
            "--prompt-id",
            &p_c,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        ans_after_rel.status.code(),
        Some(11),
        "answer after force release_reservation MUST fail closed (prompt invalidated): {} {}",
        String::from_utf8_lossy(&ans_after_rel.stdout),
        String::from_utf8_lossy(&ans_after_rel.stderr)
    );
    assert_eq!(count_dialog_key_sends(), 0);
}

#[test]
fn mf2_progress_projection_syncs_on_all_transitions_and_requires_human_waiting_on() {
    let sb = ReviewFixSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_dummy_cli("codex");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();

    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let screen_canary = "MF2_SECRET_SCREEN_CANARY_9911";

    let host_tokens_for = |pane: &str| -> Value {
        let doc: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
                .unwrap();
        doc["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["pane_id"] == pane)
            .unwrap()["tokens"]
            .clone()
    };

    // 1. `spawn --prompt` immediately projects Turn 1 to `card_projections` AND host tokens BEFORE any `who`!
    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "mf2-child",
            "--cwd",
            "/tmp",
            "--prompt",
            "Turn 1 work.",
            "--json",
        ],
        &lead,
    );
    assert_eq!(sp.status.code(), Some(0));
    let sp_json = parse_stdout_json(&sp);
    let pane = sp_json["data"]["pane_id"].as_str().unwrap().to_string();

    let tok_after_spawn = host_tokens_for(&pane);
    assert_eq!(
        tok_after_spawn["progress"], "T1 · working",
        "spawn --prompt MUST immediately project Turn 1 to host tokens: {tok_after_spawn}"
    );
    assert_eq!(tok_after_spawn["turn"], "1");
    assert_eq!(tok_after_spawn["turn_state"], "active");
    assert_eq!(tok_after_spawn["waiting_on"], "child");

    let me_after_spawn = parse_stdout_json(&sb.run_no_stdin(&["me", "--json"], &lead));
    assert_eq!(
        me_after_spawn["data"]["children"][0]["progress"]["label"],
        "T1 · working"
    );
    assert_eq!(
        me_after_spawn["data"]["children"][0]["progress"]["waiting_on"],
        "child"
    );

    // 2. `peek` on `requires_human`-downgraded approval MUST project `waiting_on = user`
    //    (NOT `parent`!) to `PeekResult.progress`, host tokens, `me`, AND `who --mine`.
    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        format!(
            "Security confirmation ({screen_canary}): bypass permissions for this session?\n› 1. Allow once\n  2. Deny\n"
        ),
    )
    .unwrap();
    let pk_sec = parse_stdout_json(&sb.run_no_stdin(&["peek", "mf2-child", "--json"], &lead));
    assert_eq!(pk_sec["data"]["blocking"]["requires_human"], true);
    assert_eq!(pk_sec["data"]["waiting_on"], "user");
    assert_eq!(
        pk_sec["data"]["progress"]["waiting_on"], "user",
        "peek progress projection MUST report waiting_on=user for requires_human approval: {pk_sec}"
    );
    assert_eq!(
        host_tokens_for(&pane)["waiting_on"],
        "user",
        "host tokens MUST project waiting_on=user for requires_human approval"
    );
    let me_sec = parse_stdout_json(&sb.run_no_stdin(&["me", "--json"], &lead));
    assert_eq!(
        me_sec["data"]["children"][0]["progress"]["waiting_on"], "user",
        "me MUST preserve waiting_on=user after requires_human peek: {me_sec}"
    );
    let who_sec = parse_stdout_json(&sb.run_no_stdin(&["who", "--mine", "--json"], &lead));
    assert_eq!(
        who_sec["data"]["matches"][0]["progress"]["waiting_on"], "user",
        "who --mine MUST preserve waiting_on=user after requires_human peek: {who_sec}"
    );
    assert_eq!(host_tokens_for(&pane)["waiting_on"], "user");

    // 3. `answer` returning `AnswerStatus::Unknown` MUST project `waiting_on = user` to progress & host tokens.
    let approval_screen = format!(
        "Do you want to run `make {screen_canary}`?\n› 1. Allow once\n  2. Deny\nEnter to select · Esc to cancel\n"
    );
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        &approval_screen,
    )
    .unwrap();
    let pk_app = parse_stdout_json(&sb.run_no_stdin(&["peek", "mf2-child", "--json"], &lead));
    assert_eq!(
        pk_app["data"]["progress"]["label"],
        "T1 · blocked (approval)"
    );
    assert_eq!(pk_app["data"]["progress"]["waiting_on"], "parent");
    assert_eq!(host_tokens_for(&pane)["waiting_on"], "parent");
    let pid_unk = pk_app["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        "ambiguous garbled output line\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "starting",
    )
    .unwrap();
    let ans_unk = parse_stdout_json(&sb.run_no_stdin(
        &[
            "answer",
            "mf2-child",
            "--prompt-id",
            &pid_unk,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    ));
    assert_eq!(ans_unk["data"]["status"], "unknown");
    assert_eq!(ans_unk["data"]["waiting_on"], "user");
    assert_eq!(
        ans_unk["data"]["progress"]["waiting_on"], "user",
        "answer unknown MUST project waiting_on=user: {ans_unk}"
    );
    assert_eq!(
        host_tokens_for(&pane)["waiting_on"],
        "user",
        "host tokens MUST project waiting_on=user after AnswerStatus::Unknown"
    );

    // 3b. `answer` returning `AnswerStatus::StillBlocked` downgraded to `requires_human` MUST also
    //     project `waiting_on = user` (NOT `parent`!) to progress & host tokens.
    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        &approval_screen,
    )
    .unwrap();
    let pk_esc = parse_stdout_json(&sb.run_no_stdin(&["peek", "mf2-child", "--json"], &lead));
    let pid_esc = pk_esc["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        format!(
            "Security confirmation ({screen_canary}): bypass permissions for this session?\n› 1. Allow once\n  2. Deny\n"
        ),
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "blocked",
    )
    .unwrap();
    let ans_esc = parse_stdout_json(&sb.run_no_stdin(
        &[
            "answer",
            "mf2-child",
            "--prompt-id",
            &pid_esc,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    ));
    assert_eq!(ans_esc["data"]["status"], "still_blocked");
    assert_eq!(ans_esc["data"]["blocking"]["requires_human"], true);
    assert_eq!(ans_esc["data"]["waiting_on"], "user");
    assert_eq!(
        ans_esc["data"]["progress"]["waiting_on"], "user",
        "still_blocked requires_human MUST project waiting_on=user: {ans_esc}"
    );
    assert_eq!(
        host_tokens_for(&pane)["waiting_on"],
        "user",
        "host tokens MUST project waiting_on=user after still_blocked requires_human"
    );

    // 4. `peek(blocked approval)` -> `stop` (`stopping` -> `interrupted`) immediately updates host tokens & `me`.
    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        &approval_screen,
    )
    .unwrap();
    let _ = sb.run_no_stdin(&["peek", "mf2-child", "--json"], &lead);
    assert_eq!(
        host_tokens_for(&pane)["progress"],
        "T1 · blocked (approval)"
    );
    assert_eq!(host_tokens_for(&pane)["waiting_on"], "parent");

    fs::write(sb.mock_state.join(format!("ignore_interrupt_{pane}")), "1").unwrap();
    let st_timeout = sb.run_no_stdin(
        &[
            "stop",
            "mf2-child",
            "--turn",
            "1",
            "--timeout",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(st_timeout.status.code(), Some(7));
    assert_eq!(
        host_tokens_for(&pane)["progress"],
        "T1 · stopping",
        "stop entering stopping MUST immediately update host progress token"
    );
    assert_eq!(host_tokens_for(&pane)["turn_state"], "stopping");
    assert_eq!(host_tokens_for(&pane)["waiting_on"], "child");
    let me_stopping = parse_stdout_json(&sb.run_no_stdin(&["me", "--json"], &lead));
    assert_eq!(
        me_stopping["data"]["children"][0]["progress"]["label"],
        "T1 · stopping"
    );

    let _ = fs::remove_file(sb.mock_state.join(format!("ignore_interrupt_{pane}")));
    let st_fin = sb.run_no_stdin(&["stop", "mf2-child", "--turn", "1", "--json"], &lead);
    assert_eq!(st_fin.status.code(), Some(0));
    assert_eq!(
        host_tokens_for(&pane)["progress"],
        "T1 · interrupted",
        "stop finalizing interrupted MUST immediately update host progress token"
    );
    assert_eq!(host_tokens_for(&pane)["turn_state"], "closed");
    assert_eq!(host_tokens_for(&pane)["waiting_on"], "none");

    // 5. `peek(blocked approval)` -> `stop --abandon` immediately updates projection to `T2 · abandoned`, `wait:none`.
    let _ = fs::remove_file(sb.mock_state.join(format!("screen_{pane}")));
    sb.set_herdr_status(&pane, "idle", true);
    let ask2 = sb.run_with_stdin(&["ask", "mf2-child", "--json"], &lead, "Turn 2 work.\n");
    assert_eq!(ask2.status.code(), Some(0));
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        &approval_screen,
    )
    .unwrap();
    sb.set_herdr_status(&pane, "blocked", true);
    let _ = sb.run_no_stdin(&["peek", "mf2-child", "--json"], &lead);
    assert_eq!(
        host_tokens_for(&pane)["progress"],
        "T2 · blocked (approval)"
    );
    let ab2 = sb.run_no_stdin(
        &["stop", "mf2-child", "--turn", "2", "--abandon", "--json"],
        &lead,
    );
    assert_eq!(ab2.status.code(), Some(0));
    assert_eq!(
        host_tokens_for(&pane)["progress"],
        "T2 · abandoned",
        "stop --abandon MUST immediately update host progress token (not stay blocked)"
    );
    assert_eq!(host_tokens_for(&pane)["turn_state"], "closed");
    assert_eq!(host_tokens_for(&pane)["waiting_on"], "none");
    let me_ab2 = parse_stdout_json(&sb.run_no_stdin(&["me", "--json"], &lead));
    assert_eq!(
        me_ab2["data"]["children"][0]["progress"]["label"],
        "T2 · abandoned"
    );
    assert_eq!(
        me_ab2["data"]["children"][0]["progress"]["waiting_on"],
        "none"
    );

    // 6. `awaiting_reply` -> `steer` immediately updates projection to active/working (`wait:child`),
    //    and `reply` immediately updates projection to `T3 · answered` (`wait:none`) BEFORE any `who`!
    let _ = fs::remove_file(sb.mock_state.join(format!("screen_{pane}")));
    sb.set_herdr_status(&pane, "idle", true);
    let ask3 = sb.run_with_stdin(&["ask", "mf2-child", "--json"], &lead, "Turn 3 work.\n");
    assert_eq!(ask3.status.code(), Some(0));
    let ask3_id = parse_stdout_json(&ask3)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Child goes idle without replying -> `result` transitions to `awaiting_reply`.
    sb.set_herdr_status(&pane, "idle", true);
    let _ = sb.run_no_stdin(&["result", &ask3_id, "--json"], &lead);
    assert_eq!(host_tokens_for(&pane)["progress"], "T3 · awaiting_reply");
    assert_eq!(host_tokens_for(&pane)["waiting_on"], "parent");

    // Steer transitions back to `active` -> host tokens & `me` MUST update immediately!
    let steer3 = sb.run_with_stdin(
        &["steer", "mf2-child", "--json"],
        &lead,
        "Include regression test.\n",
    );
    assert_eq!(steer3.status.code(), Some(0));
    assert_eq!(
        host_tokens_for(&pane)["progress"],
        "T3 · working",
        "steer MUST immediately update host progress from awaiting_reply to working"
    );
    assert_eq!(host_tokens_for(&pane)["turn_state"], "active");
    assert_eq!(host_tokens_for(&pane)["waiting_on"], "child");

    // Child replies -> host tokens & `me` MUST immediately update to `T3 · answered` BEFORE any `who`!
    let child_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", pane.as_str())];
    let rep3 = sb.run_with_stdin(&["reply", &ask3_id], &child_env, "Turn 3 complete.\n");
    assert_eq!(rep3.status.code(), Some(0));
    assert_eq!(
        host_tokens_for(&pane)["progress"],
        "T3 · answered",
        "reply MUST immediately update host progress token to T3 · answered"
    );
    assert_eq!(host_tokens_for(&pane)["turn_state"], "closed");
    assert_eq!(host_tokens_for(&pane)["waiting_on"], "none");

    // Zero screen-canary leak in host tokens or daemon SQLite/WAL!
    let agents_raw = fs::read_to_string(sb.mock_state.join("agents.json")).unwrap();
    assert!(
        !agents_raw.contains(screen_canary),
        "screen canary MUST NEVER enter projected host tokens"
    );
}

#[test]
fn mf4_unbound_spawn_reservation_isolation_across_peek_ask_tell_me_and_who() {
    let sb = ReviewFixSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_dummy_cli("codex");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();

    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let peer = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];
    let unbound_pane = "w1:p95";
    let unbound_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", unbound_pane)];

    // Reconcile `lead` and `peer` into SQLite via `who`.
    let boot = sb.run_no_stdin(&["who", "--json"], &lead);
    assert_eq!(boot.status.code(), Some(0));

    // Look up `lead`'s authoritative `instance_id` and `session_id` from `me --json`.
    let lead_me = parse_stdout_json(&sb.run_no_stdin(&["me", "--json"], &lead));
    let lead_id = lead_me["data"]["instance_id"].as_str().unwrap().to_string();

    // Seed an unbound `persist_failed` `spawn_reservations` row for pane `w1:p95` (`child_instance_id = NULL`,
    // NO `spawn_relations` row, and NO `instances` row yet!), then add `w1:p95` to mock host `agents.json`.
    {
        let now = 1_797_400_000_000i64;
        let mut store = patmat_store::Store::open(&sb.state_dir, now).unwrap();
        let lead_rec = store.get_instance(&lead_id).unwrap().unwrap();
        let op_pf = patmat_core::ids::format_id(patmat_core::ids::IdKind::Operation, [0xf4; 16]);
        let rid = match store
            .reserve_spawn_operation_and_slot(
                &patmat_store::NewSpawnReservationParams {
                    operation_id: &op_pf,
                    parent_instance_id: &lead_id,
                    session_id: &lead_rec.session_id,
                    kind: "claude",
                    worktree_root: Some("/tmp"),
                    is_write_task: true,
                    canonical_args: b"mf4-unbound",
                    now_ms: now,
                },
                &patmat_core::ConcurrencyConfig::default(),
                || [0xf5; 16],
            )
            .unwrap()
        {
            patmat_store::SpawnAdmission::Reserved { reservation, .. } => {
                reservation.reservation_id
            }
            other => panic!("expected Reserved, got {other:?}"),
        };
        store
            .mark_spawn_reservation_state(
                &rid,
                patmat_store::SpawnReservationState::PersistFailed,
                Some(unbound_pane),
                now + 1,
            )
            .unwrap();
    }
    {
        let path = sb.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        doc["result"]["agents"].as_array_mut().unwrap().push(json!({
            "pane_id": unbound_pane,
            "name": "unbound-sub",
            "agent": "claude",
            "agent_status": "idle",
            "cwd": "/tmp",
            "tab_id": "tab-95",
            "terminal_id": "term_unbound_95",
            "state_change_seq": 1,
            "agent_session": {
                "agent": "claude",
                "source": "herdr:claude",
                "kind": "id",
                "value": "sess-unbound-95"
            },
            "tokens": {"name": "unbound-sub", "short": "未绑定子", "role": "worker"}
        }));
        fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    }

    // 1. Strictly read-only `me --json` on unbound sub-agent BEFORE any `instances` row exists:
    //    MUST report `agent_role = "sub_agent"`, hide `capacity` & `orphan_reservations`, and perform
    //    ZERO SQLite writes & ZERO host writes!
    fs::write(sb.mock_state.join("herdr.log"), "").unwrap();
    let probe_store = patmat_store::Store::open(&sb.state_dir, 1_797_400_000_010).unwrap();
    let inst_count_before: i64 = probe_store
        .connection()
        .query_row("SELECT COUNT(*) FROM instances", [], |r| r.get(0))
        .unwrap();
    let dv_before: i64 = probe_store
        .connection()
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .unwrap();

    let unbound_me = parse_stdout_json(&sb.run_no_stdin(&["me", "--json"], &unbound_env));
    assert_eq!(
        unbound_me["data"]["agent_role"], "sub_agent",
        "unbound spawn_reservation MUST be classified as sub_agent by `me`: {unbound_me}"
    );
    assert!(
        unbound_me["data"]
            .get("capacity")
            .is_none_or(Value::is_null),
        "unbound sub_agent MUST NOT receive global capacity in `me`: {unbound_me}"
    );
    assert_eq!(
        unbound_me["data"]
            .get("orphan_reservations")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        0,
        "unbound sub_agent MUST NOT receive orphan_reservations in `me`: {unbound_me}"
    );
    assert_eq!(
        unbound_me["data"]["parent"]["instance_id"], lead_id,
        "unbound sub_agent `me` should still identify its spawning parent"
    );

    let inst_count_after: i64 = probe_store
        .connection()
        .query_row("SELECT COUNT(*) FROM instances", [], |r| r.get(0))
        .unwrap();
    let dv_after: i64 = probe_store
        .connection()
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        inst_count_after, inst_count_before,
        "me MUST NOT write instances rows"
    );
    assert_eq!(
        dv_after, dv_before,
        "me MUST perform ZERO SQLite writes (PRAGMA data_version changed)"
    );
    let me_herdr_log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
    assert!(
        !me_herdr_log.contains("report-metadata")
            && !me_herdr_log.contains("send-keys")
            && !me_herdr_log.contains("prompt"),
        "me MUST perform ZERO host writes: {me_herdr_log}"
    );

    // 2. `peek` as unbound sub-agent MUST fail with `not_authorized` (exit 9) BEFORE `roster_snapshot`!
    fs::write(sb.mock_state.join("herdr.log"), "").unwrap();
    let pk_unbound = sb.run_no_stdin(&["peek", "nonexistent-probe", "--json"], &unbound_env);
    assert_eq!(
        pk_unbound.status.code(),
        Some(9),
        "unbound sub-agent peek MUST return exit 9 (not_authorized): stdout={} stderr={}",
        String::from_utf8_lossy(&pk_unbound.stdout),
        String::from_utf8_lossy(&pk_unbound.stderr)
    );
    assert_eq!(
        parse_stdout_json(&pk_unbound)["error"]["code"],
        "not_authorized"
    );
    let peek_herdr_log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
    let agent_list_count = peek_herdr_log
        .lines()
        .filter(|l| l.trim() == "agent list")
        .count();
    assert_eq!(
        agent_list_count, 1,
        "unbound sub-agent peek MUST only call agent list once (identify_caller) and reject BEFORE roster_snapshot: {peek_herdr_log}"
    );
    assert!(
        !peek_herdr_log.contains("agent read"),
        "unbound sub-agent peek MUST NEVER read target screen: {peek_herdr_log}"
    );

    // 3. `me --json` STILL classifies unbound sub-agent as `sub_agent` AFTER `instances` row exists!
    let unbound_me_after = parse_stdout_json(&sb.run_no_stdin(&["me", "--json"], &unbound_env));
    assert_eq!(unbound_me_after["data"]["agent_role"], "sub_agent");
    assert!(
        unbound_me_after["data"]
            .get("capacity")
            .is_none_or(Value::is_null)
    );
    assert_eq!(
        unbound_me_after["data"]
            .get("orphan_reservations")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        0
    );

    // 4. `ask` and `tell` as unbound sub-agent targeting a NONEXISTENT name MUST reject with
    //    `not_authorized` (exit 9) BEFORE target resolution (never leaking `target_not_found`)!
    let ask_probe = sb.run_with_stdin(
        &["ask", "nonexistent-peer-probe", "--json"],
        &unbound_env,
        "probing peer existence\n",
    );
    assert_eq!(
        ask_probe.status.code(),
        Some(9),
        "unbound sub-agent ask MUST return exit 9 before target resolution: {} {}",
        String::from_utf8_lossy(&ask_probe.stdout),
        String::from_utf8_lossy(&ask_probe.stderr)
    );
    assert_eq!(
        parse_stdout_json(&ask_probe)["error"]["code"],
        "not_authorized"
    );

    let tell_probe = sb.run_with_stdin(
        &["tell", "nonexistent-peer-probe", "--json"],
        &unbound_env,
        "probing peer existence\n",
    );
    assert_eq!(
        tell_probe.status.code(),
        Some(9),
        "unbound sub-agent tell MUST return exit 9 before target resolution: {} {}",
        String::from_utf8_lossy(&tell_probe.stdout),
        String::from_utf8_lossy(&tell_probe.stderr)
    );
    assert_eq!(
        parse_stdout_json(&tell_probe)["error"]["code"],
        "not_authorized"
    );

    // 5. `who --peers`:
    //    - Peer (`w1:p2`) MUST NOT see `unbound-sub` (`w1:p95`) listed as an ordinary Main Agent peer!
    //    - `unbound-sub` (`w1:p95`) calling `who --peers` MUST hit `caller_is_sub_agent == true` isolation!
    let peer_who = parse_stdout_json(&sb.run_no_stdin(&["who", "--peers", "--json"], &peer));
    let peer_panes: Vec<&str> = peer_who["data"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["pane_id"].as_str())
        .collect();
    assert!(
        peer_panes.contains(&"w1:p1"),
        "peer should see lead Main Agent: {peer_who}"
    );
    assert!(
        !peer_panes.contains(&unbound_pane),
        "who --peers MUST NOT mislist unbound sub-agent reservation as Main Agent peer: {peer_who}"
    );

    let unbound_who_peers =
        parse_stdout_json(&sb.run_no_stdin(&["who", "--peers", "--json"], &unbound_env));
    assert_eq!(
        unbound_who_peers["data"]["matches"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "unbound sub-agent calling who --peers MUST get empty matches: {unbound_who_peers}"
    );
    assert!(
        unbound_who_peers["data"]["no_match"]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("sub-agent"),
        "unbound sub-agent calling who --peers MUST report sub-agent isolation reason: {unbound_who_peers}"
    );
    assert!(
        unbound_who_peers["data"]
            .get("capacity")
            .is_none_or(Value::is_null),
        "unbound sub-agent calling who MUST NOT expose global capacity: {unbound_who_peers}"
    );
    assert_eq!(
        unbound_who_peers["data"]
            .get("orphan_reservations")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        0,
        "unbound sub-agent calling who MUST NOT expose orphan_reservations: {unbound_who_peers}"
    );

    // Parent (`lead`) remains a Main Agent and CAN still see its own capacity and orphan reservation!
    let lead_me_after = parse_stdout_json(&sb.run_no_stdin(&["me", "--json"], &lead));
    assert_eq!(lead_me_after["data"]["agent_role"], "main");
    assert_eq!(lead_me_after["data"]["capacity"]["orphan_count"], 1);
    assert_eq!(
        lead_me_after["data"]["orphan_reservations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
