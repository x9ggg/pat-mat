//! End-to-end integration tests for Phase 2 Issue #21 (`[18] 按职责找人与身份自查`):
//! - Strictly read-only `patmat me [--json]` / MCP `me`: zero SQLite writes (verified on both
//!   empty DB and disappeared-sibling DB vs `who`), zero host card/rename/sid mutations across
//!   both `herdr` and `hc`.
//! - `patmat who [QUERY...] [--peers|--mine] [--json]`, `patmat find` alias, and MCP `who`:
//!   search by session, directory, role, doing, name, short label, and CLI kind; exact vs fuzzy
//!   classification; multi-match ambiguity (shows cwd + qualified address); duplicate name session
//!   tagging; authoritative `--peers` / `--mine` filtering (including sub-agent isolation and
//!   rejection of forged `tokens.parent`); no-match missing-info & candidates with zero auto-dispatch;
//!   and 100% Phase 1 `who --json` bare-array compatibility.
//! - Default full name rules: Phase 1 `project` baseline preserved; opt-in
//!   `naming.default_full_name = "project-cli"` distinguishes Claude & Codex in the same repo and
//!   truncates ONLY the project part so CLI + `-2`..`-9` suffix stay intact within 32 chars;
//!   Chinese short names (<=12 display cols) preserved; `PATMAT_TEST_MODE=1` config isolation.
//! - Missing-card hint (default non-blocking in CLI & MCP return values) and strict mode
//!   (`card.strict = true` / `card.mode = "strict"`) blocking new `ask`/`tell`/`spawn` with
//!   `card_incomplete` (exit 11) while NEVER blocking `reply`, `me`, `who`, `find`, `card`,
//!   `result`, or `doctor`.
//! - Fail-closed capability negotiation (`me.readonly.v1`, `who.query.v1`) against a legacy
//!   Phase 1 daemon with empty `HelloResult.capabilities`.

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use patmat_proto::{
    HelloResult, MAX_FRAME_BYTES, PROTO_VERSION, RpcResponse, parse_request, read_frame,
    write_frame,
};
use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

struct TestSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    config_dir: PathBuf,
    socket_path: PathBuf,
}

impl TestSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm21-")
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

    fn run_no_stdin(&self, args: &[&str], envs: &[(&str, &str)]) -> std::process::Output {
        let mut cmd = self.cmd(args);
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.output().unwrap()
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
        let line = stdout.lines().next().expect("mcp response line");
        serde_json::from_str(line).expect("valid mcp json")
    }

    fn write_config(&self, toml: &str) {
        let cfg = self.config_dir.join("config.toml");
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        fs::write(&cfg, toml).unwrap();
    }

    fn remove_config(&self) {
        let cfg = self.config_dir.join("config.toml");
        let _ = fs::remove_file(cfg);
    }

    fn stop_daemon(&self) {
        if self.socket_path.exists() {
            let _ = self.run_no_stdin(&["daemon", "stop"], &[]);
        }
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
        jq -cn --arg p "$target" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
        printf '{"result":{"ok":true}}\n'
        ;;
      read)
        printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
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
        tab_for_pane=$(cat "$state/tab_for_${pane}" 2>/dev/null || echo "tab-new")
        tmp=$(mktemp)
        if [ "$kind" = "codex" ] && [ -f "$state/preturn_codex" ]; then
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_for_pane" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, terminal_id:("term-preturn-" + $p), state_change_seq:1, agent_session:null, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        else
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_for_pane" --arg sv "sess-${pane}-${name}" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, terminal_id:("term-" + $p), state_change_seq:1, agent_session:{agent:$k, kind:"id", source:("herdr:" + $k), value:$sv}, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        fi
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
              kv=$2; k=${kv%%=*}; v=${kv#*=}
              jq --arg p "$pane" --arg k "$k" --arg v "$v" \
                '.result.agents |= map(if .pane_id == $p then .tokens[$k] = $v else . end)' "$tmp" >"$tmp.2"
              mv "$tmp.2" "$tmp"
              shift 2 ;;
            --clear-token)
              k=$2
              jq --arg p "$pane" --arg k "$k" \
                '.result.agents |= map(if .pane_id == $p then del(.tokens[$k]) else . end)' "$tmp" >"$tmp.2"
              mv "$tmp.2" "$tmp"
              shift 2 ;;
            --source | --ttl-ms) shift 2 ;;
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
        pane_id="w1:p$((80 + seq))"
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
    printf 'hc 0.1.22-mock\n'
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
      k=${kv%%=*}; v=${kv#*=}
      if [ -z "$v" ]; then
        jq --arg a "$addr" --arg k "$k" '.result.terminals |= map(if .address == $a then del(.labels[$k]) else . end)' "$tmp" >"$tmp.2"
      else
        jq --arg a "$addr" --arg k "$k" --arg v "$v" '.result.terminals |= map(if .address == $a then .labels = ((.labels // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp.2"
      fi
      mv "$tmp.2" "$tmp"
    done
    mv "$tmp" "$state/terminals.json"
    printf '{"ok":true}\n'
    ;;
  send)
    addr=$2; text=$3
    jq -cn --arg p "$addr" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
    printf '{"started":true}\n'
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
    seq=$(cat "$state/hc_spawn_seq" 2>/dev/null || echo 0)
    seq=$((seq + 1))
    printf '%s\n' "$seq" >"$state/hc_spawn_seq"
    addr="t$((80 + seq))"
    pid=$((6000 + seq))
    created_ms=$((1700000100000 + seq))
    parent_val=${HC_TERMINAL_ID:-}
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg c "$cwd" --arg k "$kind" \
      --argjson l "$labels_json" --arg parent "$parent_val" --argjson pid "$pid" --argjson cms "$created_ms" \
      '.result.terminals += [{address:$a, name:$n, state:"live", reported:true, turn:1, pid:$pid, created_ms:$cms, parent:$parent, cwd:$c, foreground:{name:$k, cwd:$c}, status:{app:$k, state:"idle"}, labels:$l}]' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"address":"%s"}\n' "$addr"
    ;;
  wait)
    printf '{"ok":true}\n'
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
        let path = self.bin_dir.join("hc");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

impl Drop for TestSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn db_counts(state_dir: &Path) -> (i64, i64, i64) {
    let store = Store::open(state_dir, 1_700_000_000_000).unwrap();
    let ws: i64 = store
        .connection()
        .query_row("SELECT count(*) FROM workspace_sessions", [], |r| r.get(0))
        .unwrap();
    let inst: i64 = store
        .connection()
        .query_row("SELECT count(*) FROM instances", [], |r| r.get(0))
        .unwrap();
    let ops: i64 = store
        .connection()
        .query_row("SELECT count(*) FROM operations", [], |r| r.get(0))
        .unwrap();
    (ws, inst, ops)
}

#[test]
fn me_is_strictly_readonly_zero_sqlite_writes_and_zero_host_writes_both_hosts() {
    // 1. herdr: unnamed Codex with CODEX_THREAD_ID -> `me` writes ZERO SQLite rows and ZERO host cards!
    {
        let sb = TestSandbox::new();
        sb.install_mock_herdr();
        let herdr_sock = sb.mock_state.join("dev.sock");
        fs::write(&herdr_sock, "").unwrap();
        let sock_str = fs::canonicalize(&herdr_sock)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        fs::write(
            sb.mock_state.join("sessions.json"),
            json!({"sessions":[{"name":"dev","socket_path":sock_str,"running":true,"pid":7777}]})
                .to_string(),
        )
        .unwrap();
        let initial = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": null, "agent": "codex", "agent_status": "idle",
                        "cwd": "/tmp/payments", "terminal_id": "term_1",
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "thread-ro-1"},
                        "tokens": {}
                    },
                    {
                        "pane_id": "w1:p2", "name": "db", "agent": "claude", "agent_status": "idle",
                        "cwd": "/tmp/db", "terminal_id": "term_2",
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-db"},
                        "tokens": {"name": "db", "short": "数据库", "role": "SQL migrations"}
                    }
                ]
            }
        });
        fs::write(sb.mock_state.join("agents.json"), initial.to_string()).unwrap();

        let env = [
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("HERDR_SOCKET_PATH", sock_str.as_str()),
            ("CODEX_THREAD_ID", "thread-ro-1"),
        ];

        // CLI `me --json` on brand-new daemon DB.
        let out = sb.run_no_stdin(&["me", "--json"], &env);
        assert!(
            out.status.success(),
            "me --json failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["ok"], true);
        assert_eq!(doc["data"]["pane_id"], "w1:p1");
        assert_eq!(doc["data"]["instance_id"], Value::Null);
        assert_eq!(doc["data"]["agent_role"], "main");
        assert_eq!(doc["data"]["card"]["complete"], false);
        assert_eq!(
            doc["data"]["card"]["missing_fields"],
            json!(["name", "role"])
        );
        assert!(!doc["warnings"].as_array().unwrap().is_empty());

        // MCP `me` also succeeds cleanly.
        let mcp = sb.mcp_call(&env, "me", json!({}));
        assert_eq!(mcp["result"]["isError"], false);
        assert_eq!(
            mcp["result"]["structuredContent"]["data"]["pane_id"],
            "w1:p1"
        );

        // HARD PROOF 1: ZERO rows written to SQLite (`workspace_sessions`, `instances`, `operations` all 0)!
        assert_eq!(
            db_counts(&sb.state_dir),
            (0, 0, 0),
            "patmat me / MCP me MUST write ZERO rows to SQLite"
        );
        // HARD PROOF 2: ZERO host card mutations (`rename` / `report-metadata`)!
        let log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
        assert!(
            !log.contains("rename") && !log.contains("report-metadata"),
            "me MUST NOT rename pane or project Codex sid: {log}"
        );

        // Now call `who` to populate SQLite with w1:p1 & w1:p2, then remove w1:p2 from host roster.
        let who1 = sb.run_no_stdin(&["who"], &env);
        assert!(who1.status.success());
        assert_eq!(db_counts(&sb.state_dir).1, 2);

        let after_exit = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": null, "agent": "codex", "agent_status": "idle",
                        "cwd": "/tmp/payments", "terminal_id": "term_1",
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "thread-ro-1"},
                        "tokens": {}
                    }
                ]
            }
        });
        fs::write(sb.mock_state.join("agents.json"), after_exit.to_string()).unwrap();

        let me_after = sb.run_no_stdin(&["me", "--json"], &env);
        assert!(me_after.status.success());
        let me_doc: Value = serde_json::from_slice(&me_after.stdout).unwrap();
        assert!(me_doc["data"]["instance_id"].as_str().is_some());

        // HARD PROOF 3: `w1:p2` MUST STILL have `ended_at IS NULL` after `me`, then `who` marks it ended!
        let ended_after_me: Option<i64> = {
            let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
            store
                .connection()
                .query_row(
                    "SELECT ended_at FROM instances WHERE pane_id = 'w1:p2'",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert!(
            ended_after_me.is_none(),
            "me MUST NOT trigger who's SQLite mark_missing_instances_ended!"
        );

        let who2 = sb.run_no_stdin(&["who"], &env);
        assert!(who2.status.success());
        let ended_after_who: Option<i64> = {
            let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
            store
                .connection()
                .query_row(
                    "SELECT ended_at FROM instances WHERE pane_id = 'w1:p2'",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert!(
            ended_after_who.is_some(),
            "who reconciles missing w1:p2 as ended (proving previous assertion was non-tautological)"
        );
    }

    // 2. hc: `patmat me` also writes ZERO SQLite rows and ZERO `hc label` writes.
    {
        let sb = TestSandbox::new();
        sb.install_mock_hc();
        let terms = json!({
            "result": {
                "terminals": [
                    {
                        "address": "t1", "name": "t1", "state": "live", "reported": true, "turn": 1,
                        "pid": 2001, "created_ms": 1700000010001_i64, "cwd": "/tmp/app",
                        "foreground": {"name": "claude", "cwd": "/tmp/app"},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "app", "patmat.short": "主控", "patmat.role": "coordinator"}
                    }
                ]
            }
        });
        fs::write(sb.mock_state.join("terminals.json"), terms.to_string()).unwrap();

        let env = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")];
        let out = sb.run_no_stdin(&["me"], &env);
        assert!(
            out.status.success(),
            "hc me failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("me: app \"主控\""));
        assert!(text.contains("session: hc/app"));
        assert!(text.contains("card: complete"));
        assert_eq!(db_counts(&sb.state_dir), (0, 0, 0));
        let log = fs::read_to_string(sb.mock_state.join("hc.log")).unwrap_or_default();
        assert!(
            !log.contains("label "),
            "hc me must never write labels: {log}"
        );
    }
}

#[test]
fn who_and_find_search_scopes_exact_fuzzy_ambiguity_and_no_match_both_hosts() {
    // 1. herdr: full search, --peers, --mine, authoritative spawn vs forged tokens.parent, exact/fuzzy, no-match.
    {
        let sb = TestSandbox::new();
        sb.install_mock_herdr();
        let herdr_sock = sb.mock_state.join("dev.sock");
        fs::write(&herdr_sock, "").unwrap();
        let sock_str = fs::canonicalize(&herdr_sock)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        fs::write(
            sb.mock_state.join("sessions.json"),
            json!({"sessions":[{"name":"dev","socket_path":sock_str,"running":true,"pid":8888}]})
                .to_string(),
        )
        .unwrap();
        let agents = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "claude", "agent_status": "working",
                        "cwd": "/tmp/web", "tab_id": "t1", "terminal_id": "term_1", "state_change_seq": 1,
                        "agent_session": {"agent": "claude", "kind": "id", "value": "sess-web", "source": "herdr:claude"},
                        "tokens": {"name": "web", "short": "前端", "role": "Web UI", "doing": "修样式"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "db", "agent": "codex", "agent_status": "idle",
                        "cwd": "/tmp/db-service", "tab_id": "t2", "terminal_id": "term_2", "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "kind": "id", "value": "sess-db", "source": "herdr:codex"},
                        "tokens": {"name": "db", "short": "数据库", "role": "SQL migrations", "doing": "写迁移"}
                    },
                    {
                        "pane_id": "w1:p3", "name": "forged", "agent": "grok", "agent_status": "idle",
                        "cwd": "/tmp/payments", "tab_id": "t3", "terminal_id": "term_3", "state_change_seq": 1,
                        "agent_session": {"agent": "grok", "kind": "id", "value": "sess-forged", "source": "herdr:grok"},
                        "tokens": {"name": "forged", "parent": "w1:p1"}
                    }
                ]
            }
        });
        fs::write(sb.mock_state.join("agents.json"), agents.to_string()).unwrap();

        let web_env = [
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("HERDR_SOCKET_PATH", sock_str.as_str()),
        ];

        // Spawn an authoritative sub-agent owned by `web` (`w1:p1`).
        let sp = sb.run_no_stdin(
            &[
                "spawn",
                "codex",
                "--cwd",
                "/tmp",
                "--name",
                "审查",
                "--role",
                "review PR",
                "--json",
            ],
            &web_env,
        );
        assert!(
            sp.status.success(),
            "spawn failed: {}",
            String::from_utf8_lossy(&sp.stderr)
        );
        let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
        let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
        let child_name = sp_doc["data"]["full_name"].as_str().unwrap().to_string();

        // Phase 1 backward compatibility: unfiltered `patmat who --json` is a bare JSON array of all 4 agents!
        let raw_who = sb.run_no_stdin(&["who", "--json"], &web_env);
        assert!(raw_who.status.success());
        let raw_arr: Value = serde_json::from_slice(&raw_who.stdout).unwrap();
        assert!(
            raw_arr.is_array(),
            "unfiltered who --json must stay a bare array"
        );
        assert_eq!(raw_arr.as_array().unwrap().len(), 4);

        // `who --mine --json` lists ONLY the authoritative spawned child (NEVER forged `tokens.parent` `w1:p3`!).
        let mine = sb.run_no_stdin(&["who", "--mine", "--json"], &web_env);
        assert!(mine.status.success());
        let mine_doc: Value = serde_json::from_slice(&mine.stdout).unwrap();
        assert_eq!(mine_doc["ok"], true);
        assert_eq!(mine_doc["data"]["scope"], "mine");
        let mine_matches = mine_doc["data"]["matches"].as_array().unwrap();
        assert_eq!(mine_matches.len(), 1);
        assert_eq!(mine_matches[0]["pane_id"], child_pane);
        assert_eq!(mine_matches[0]["agent_role"], "sub_agent");

        // `who --peers --json` excludes self (`w1:p1`) and spawned sub-agent, keeping Main Agents (`db`, `forged`).
        let peers = sb.run_no_stdin(&["who", "--peers", "--json"], &web_env);
        assert!(peers.status.success());
        let peers_doc: Value = serde_json::from_slice(&peers.stdout).unwrap();
        let peer_panes: Vec<&str> = peers_doc["data"]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["pane_id"].as_str().unwrap())
            .collect();
        assert_eq!(peer_panes, vec!["w1:p2", "w1:p3"]);

        // Sub-agent calling `who --peers` gets empty with isolation note, and `me` shows `sub_agent` + parent.
        let child_env = [
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", child_pane.as_str()),
            ("HERDR_SOCKET_PATH", sock_str.as_str()),
        ];
        let child_me = sb.run_no_stdin(&["me", "--json"], &child_env);
        assert!(child_me.status.success());
        let child_me_doc: Value = serde_json::from_slice(&child_me.stdout).unwrap();
        assert_eq!(child_me_doc["data"]["agent_role"], "sub_agent");
        assert_eq!(child_me_doc["data"]["parent"]["pane_id"], "w1:p1");

        let child_peers = sb.run_no_stdin(&["who", "--peers", "--json"], &child_env);
        assert!(child_peers.status.success());
        let child_peers_doc: Value = serde_json::from_slice(&child_peers.stdout).unwrap();
        assert!(
            child_peers_doc["data"]["matches"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            child_peers_doc["data"]["no_match"]["reason"]
                .as_str()
                .unwrap()
                .contains("sub-agent")
        );

        // `find` alias searches by role (exact vs fuzzy), directory, doing, and session.
        let find_role = sb.run_no_stdin(
            &["find", "SQL", "migrations", "--peers", "--json"],
            &web_env,
        );
        assert!(find_role.status.success());
        let fr_doc: Value = serde_json::from_slice(&find_role.stdout).unwrap();
        assert_eq!(fr_doc["data"]["matches"].as_array().unwrap().len(), 1);
        assert_eq!(fr_doc["data"]["matches"][0]["pane_id"], "w1:p2");
        assert_eq!(fr_doc["data"]["matches"][0]["match_kind"], "exact");

        let find_fuzzy = sb.run_no_stdin(&["find", "migrat", "--peers", "--json"], &web_env);
        assert!(find_fuzzy.status.success());
        let ff_doc: Value = serde_json::from_slice(&find_fuzzy.stdout).unwrap();
        assert_eq!(ff_doc["data"]["matches"][0]["match_kind"], "fuzzy");

        let find_cwd = sb.run_no_stdin(&["find", "payments", "--json"], &web_env);
        assert!(find_cwd.status.success());
        let fc_doc: Value = serde_json::from_slice(&find_cwd.stdout).unwrap();
        assert_eq!(fc_doc["data"]["matches"][0]["pane_id"], "w1:p3");

        let find_doing = sb.run_no_stdin(&["find", "写迁移", "--json"], &web_env);
        assert!(find_doing.status.success());
        let fd_doc: Value = serde_json::from_slice(&find_doing.stdout).unwrap();
        assert_eq!(fd_doc["data"]["matches"][0]["pane_id"], "w1:p2");

        // Multi-match ambiguity: query `web` matches `web@w1:p1` (exact) and `web-codex@<child_pane>` (fuzzy).
        let multi = sb.run_no_stdin(&["find", "web"], &web_env);
        assert!(multi.status.success());
        let multi_txt = String::from_utf8_lossy(&multi.stdout);
        assert!(multi_txt.contains("web@w1:p1"), "stdout={multi_txt}");
        assert!(
            multi_txt.contains(&format!("{child_name}@{child_pane}")),
            "stdout={multi_txt}"
        );
        assert!(multi_txt.contains("/tmp/web"), "must show cwd: {multi_txt}");
        assert!(multi_txt.contains("Multiple matches"), "stdout={multi_txt}");

        // No match: reports missing card info on `forged@w1:p3`, lists candidates, zero auto-dispatch!
        let miss = sb.run_no_stdin(&["find", "billing", "--peers", "--json"], &web_env);
        assert!(miss.status.success());
        let miss_doc: Value = serde_json::from_slice(&miss.stdout).unwrap();
        assert!(miss_doc["data"]["agents"].as_array().unwrap().is_empty());
        assert_eq!(miss_doc["data"]["no_match"]["auto_dispatched"], false);
        assert!(
            miss_doc["data"]["no_match"]["missing_info"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str().unwrap_or("").contains("forged@w1:p3")),
            "must report missing role on forged@w1:p3: {miss_doc}"
        );
        assert_eq!(
            miss_doc["data"]["no_match"]["candidates"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(
            !sb.mock_state.join("deliveries").exists(),
            "no-match find must NEVER auto-dispatch any message"
        );

        // MCP `who` with query + peers + conflict validation.
        let mcp_q = sb.mcp_call(&web_env, "who", json!({"query": "数据库", "peers": true}));
        assert_eq!(mcp_q["result"]["isError"], false);
        assert_eq!(
            mcp_q["result"]["structuredContent"]["data"]["matches"][0]["pane_id"],
            "w1:p2"
        );
        let mcp_conflict = sb.mcp_call(&web_env, "who", json!({"peers": true, "mine": true}));
        assert_eq!(mcp_conflict["result"]["isError"], true);
        assert_eq!(
            mcp_conflict["result"]["structuredContent"]["error"]["code"],
            "invalid_argument"
        );

        // CLI `--peers --mine` conflict -> exit 2 usage.
        let cli_conflict = sb.run_no_stdin(&["who", "--peers", "--mine"], &web_env);
        assert_eq!(cli_conflict.status.code(), Some(2));
    }

    // 2. hc: duplicate full names across two worktrees display both directories & qualified addresses.
    {
        let sb = TestSandbox::new();
        sb.install_mock_hc();
        let terms = json!({
            "result": {
                "terminals": [
                    {
                        "address": "t1", "name": "t1", "state": "live", "reported": true, "turn": 1,
                        "pid": 3001, "created_ms": 1700000010001_i64, "cwd": "/tmp/coord",
                        "foreground": {"name": "claude", "cwd": "/tmp/coord"},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "coord", "patmat.short": "主控", "patmat.role": "coordinator"}
                    },
                    {
                        "address": "t2", "name": "t2", "state": "live", "reported": true, "turn": 1,
                        "pid": 3002, "created_ms": 1700000010002_i64, "cwd": "/tmp/repo-main",
                        "foreground": {"name": "claude", "cwd": "/tmp/repo-main"},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "api", "patmat.short": "主仓", "patmat.role": "API backend"}
                    },
                    {
                        "address": "t3", "name": "t3", "state": "live", "reported": true, "turn": 1,
                        "pid": 3003, "created_ms": 1700000010003_i64, "cwd": "/tmp/repo-wt2",
                        "foreground": {"name": "codex", "cwd": "/tmp/repo-wt2"},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "api", "patmat.short": "分支", "patmat.role": "API tests"}
                    }
                ]
            }
        });
        fs::write(sb.mock_state.join("terminals.json"), terms.to_string()).unwrap();

        let env = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")];
        let out = sb.run_no_stdin(&["who", "api"], &env);
        assert!(out.status.success());
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains("api@t2"), "txt={txt}");
        assert!(txt.contains("api@t3"), "txt={txt}");
        assert!(txt.contains("/tmp/repo-main"), "txt={txt}");
        assert!(txt.contains("/tmp/repo-wt2"), "txt={txt}");
        assert!(txt.contains("hc/app"), "txt={txt}");

        // Unfiltered `who` also tags duplicate names with session & qualified address.
        let plain = sb.run_no_stdin(&["who"], &env);
        assert!(plain.status.success());
        let ptxt = String::from_utf8_lossy(&plain.stdout);
        assert!(ptxt.contains("addr: api@t2 (hc/app)"), "ptxt={ptxt}");
        assert!(ptxt.contains("addr: api@t3 (hc/app)"), "ptxt={ptxt}");
    }
}

#[test]
fn naming_default_full_name_project_vs_project_cli_and_long_project_truncation() {
    let sb = TestSandbox::new();
    sb.install_mock_herdr();
    let herdr_sock = sb.mock_state.join("dev.sock");
    fs::write(&herdr_sock, "").unwrap();
    let sock_str = fs::canonicalize(&herdr_sock)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::write(
        sb.mock_state.join("sessions.json"),
        json!({"sessions":[{"name":"dev","socket_path":sock_str,"running":true,"pid":8888}]})
            .to_string(),
    )
    .unwrap();
    let long_dir = "/tmp/super-long-enterprise-microservice-platform";
    let agents = json!({
        "result": {
            "agents": [
                {
                    "pane_id": "w1:p1", "name": null, "agent": "claude", "agent_status": "idle",
                    "cwd": "/tmp/payments", "tab_id": "t1", "terminal_id": "term_1", "state_change_seq": 1,
                    "agent_session": {"agent": "claude", "kind": "id", "value": "s1", "source": "herdr:claude"}, "tokens": {}
                },
                {
                    "pane_id": "w1:p2", "name": null, "agent": "codex", "agent_status": "idle",
                    "cwd": "/tmp/payments", "tab_id": "t2", "terminal_id": "term_2", "state_change_seq": 1,
                    "agent_session": {"agent": "codex", "kind": "id", "value": "s2", "source": "herdr:codex"}, "tokens": {}
                },
                {
                    "pane_id": "w1:p3", "name": null, "agent": "claude", "agent_status": "idle",
                    "cwd": long_dir, "tab_id": "t3", "terminal_id": "term_3", "state_change_seq": 1,
                    "agent_session": {"agent": "claude", "kind": "id", "value": "s3", "source": "herdr:claude"}, "tokens": {}
                },
                {
                    "pane_id": "w1:p4", "name": null, "agent": "claude", "agent_status": "idle",
                    "cwd": long_dir, "tab_id": "t4", "terminal_id": "term_4", "state_change_seq": 1,
                    "agent_session": {"agent": "claude", "kind": "id", "value": "s4", "source": "herdr:claude"}, "tokens": {}
                },
                {
                    "pane_id": "w1:p5", "name": null, "agent": "claude", "agent_status": "idle",
                    "cwd": "/tmp/payments", "tab_id": "t5", "terminal_id": "term_5", "state_change_seq": 1,
                    "agent_session": {"agent": "claude", "kind": "id", "value": "s5", "source": "herdr:claude"}, "tokens": {}
                }
            ]
        }
    });
    fs::write(sb.mock_state.join("agents.json"), agents.to_string()).unwrap();

    // 1. Default (no config.toml): Phase 1 `project` rule -> `payments` + CJK short label <= 12 cols.
    let c1 = sb.run_no_stdin(
        &["card", "--name", "支付主控", "--role", "billing", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p5"),
            ("HERDR_SOCKET_PATH", sock_str.as_str()),
        ],
    );
    assert!(
        c1.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&c1.stderr)
    );
    let c1_doc: Value = serde_json::from_slice(&c1.stdout).unwrap();
    assert_eq!(c1_doc["data"]["full_name"], "payments");
    assert_eq!(c1_doc["data"]["short"], "支付主控");

    // 2. Opt-in `naming.default_full_name = "project-cli"` takes effect dynamically without daemon restart!
    sb.write_config("[naming]\ndefault_full_name = \"project-cli\"\n");

    let c_claude = sb.run_no_stdin(
        &[
            "card",
            "--name",
            "支付克",
            "--role",
            "billing API",
            "--json",
        ],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("HERDR_SOCKET_PATH", sock_str.as_str()),
        ],
    );
    assert!(c_claude.status.success());
    let cc_doc: Value = serde_json::from_slice(&c_claude.stdout).unwrap();
    assert_eq!(cc_doc["data"]["full_name"], "payments-claude");

    let c_codex = sb.run_no_stdin(
        &[
            "card",
            "--name",
            "支付码",
            "--role",
            "billing tests",
            "--json",
        ],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p2"),
            ("HERDR_SOCKET_PATH", sock_str.as_str()),
        ],
    );
    assert!(c_codex.status.success());
    let cx_doc: Value = serde_json::from_slice(&c_codex.stdout).unwrap();
    assert_eq!(cx_doc["data"]["full_name"], "payments-codex");

    // 3. Long project name truncates project segment first, keeping `-claude` and `-claude-2` <= 32 chars.
    let l1 = sb.run_no_stdin(
        &["card", "--name", "平台一", "--role", "platform", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p3"),
            ("HERDR_SOCKET_PATH", sock_str.as_str()),
        ],
    );
    assert!(l1.status.success());
    let l1_name = serde_json::from_slice::<Value>(&l1.stdout).unwrap()["data"]["full_name"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(l1_name.ends_with("-claude"), "l1={l1_name}");
    assert!(l1_name.len() <= 32, "l1={l1_name}");

    let l2 = sb.run_no_stdin(
        &["card", "--name", "平台二", "--role", "platform 2", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p4"),
            ("HERDR_SOCKET_PATH", sock_str.as_str()),
        ],
    );
    assert!(l2.status.success());
    let l2_name = serde_json::from_slice::<Value>(&l2.stdout).unwrap()["data"]["full_name"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(l2_name.ends_with("-claude-2"), "l2={l2_name}");
    assert!(l2_name.len() <= 32, "l2={l2_name}");
}

#[test]
fn missing_card_hint_default_and_strict_mode_never_blocks_protected_commands() {
    let sb = TestSandbox::new();
    sb.install_mock_herdr();
    let herdr_sock = sb.mock_state.join("dev.sock");
    fs::write(&herdr_sock, "").unwrap();
    let sock_str = fs::canonicalize(&herdr_sock)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::write(
        sb.mock_state.join("sessions.json"),
        json!({"sessions":[{"name":"dev","socket_path":sock_str,"running":true,"pid":8888}]})
            .to_string(),
    )
    .unwrap();
    let agents = json!({
        "result": {
            "agents": [
                {
                    "pane_id": "w1:p1", "name": "caller", "agent": "claude", "agent_status": "idle",
                    "cwd": "/tmp/caller", "tab_id": "t1", "terminal_id": "term_1", "state_change_seq": 1,
                    "agent_session": {"agent": "claude", "kind": "id", "value": "sess-caller", "source": "herdr:claude"},
                    "tokens": {"name": "caller"}
                },
                {
                    "pane_id": "w1:p2", "name": "peer", "agent": "codex", "agent_status": "idle",
                    "cwd": "/tmp/peer", "tab_id": "t2", "terminal_id": "term_2", "state_change_seq": 1,
                    "agent_session": {"agent": "codex", "kind": "id", "value": "sess-peer", "source": "herdr:codex"},
                    "tokens": {"name": "peer", "short": "同事", "role": "backend"}
                }
            ]
        }
    });
    fs::write(sb.mock_state.join("agents.json"), agents.to_string()).unwrap();

    let caller_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("HERDR_SOCKET_PATH", sock_str.as_str()),
    ];
    let peer_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p2"),
        ("HERDR_SOCKET_PATH", sock_str.as_str()),
    ];

    // 1. Default mode: missing card DOES NOT BLOCK ask/tell/spawn, and returns hint in CLI & MCP!
    let ask_cli = sb.run_with_stdin(&["ask", "peer", "--json"], &caller_env, "hello peer");
    assert!(ask_cli.status.success());
    let ask_doc: Value = serde_json::from_slice(&ask_cli.stdout).unwrap();
    assert_eq!(ask_doc["ok"], true);
    assert!(
        ask_doc["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("patmat card")),
        "default CLI ask must include missing-card hint in warnings: {ask_doc}"
    );

    let tell_mcp = sb.mcp_call(&caller_env, "tell", json!({"to": "peer", "body": "fyi"}));
    assert_eq!(tell_mcp["result"]["isError"], false);
    assert!(
        tell_mcp["result"]["structuredContent"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("patmat card"))
    );
    assert!(
        tell_mcp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("patmat card")
    );

    // Have `peer` (who HAS a complete card) send an ask to `caller` (who has NO card) so we can
    // prove `caller` can STILL `reply` even after strict mode is enabled!
    let incoming_ask =
        sb.run_with_stdin(&["ask", "caller", "--json"], &peer_env, "urgent question");
    assert!(incoming_ask.status.success());
    let incoming_doc: Value = serde_json::from_slice(&incoming_ask.stdout).unwrap();
    assert!(
        incoming_doc["warnings"].as_array().unwrap().is_empty(),
        "peer with complete card must have no missing-card warning"
    );
    let urgent_ask_id = incoming_doc["data"]["id"].as_str().unwrap().to_string();

    // 2. Enable strict mode via `[card] strict = true`, then verify `[card] require_on_collaborate = "strict"` too:
    sb.write_config("[card]\nstrict = true\n");
    let deliv_before = fs::read_to_string(sb.mock_state.join("deliveries"))
        .unwrap_or_default()
        .lines()
        .count();

    // New `ask`, `tell`, `spawn` MUST BE BLOCKED with exit 11 (`card_incomplete`), zero deliveries/spawns!
    let strict_ask = sb.run_with_stdin(&["ask", "peer", "--json"], &caller_env, "blocked ask");
    assert_eq!(strict_ask.status.code(), Some(11));
    let sa_doc: Value = serde_json::from_slice(&strict_ask.stdout).unwrap();
    assert_eq!(sa_doc["ok"], false);
    assert_eq!(sa_doc["error"]["code"], "card_incomplete");
    assert_eq!(sa_doc["error"]["recovery"], "needs_user");
    assert_eq!(sa_doc["error"]["retry_safe"], true);

    // Unified `#23` key `require_on_collaborate = "strict"` enforces the exact same block.
    sb.write_config("[card]\nrequire_on_collaborate = \"strict\"\n");
    let strict_req = sb.run_with_stdin(&["ask", "peer", "--json"], &caller_env, "blocked ask 2");
    assert_eq!(strict_req.status.code(), Some(11));
    assert_eq!(
        serde_json::from_slice::<Value>(&strict_req.stdout).unwrap()["error"]["code"],
        "card_incomplete"
    );

    let strict_tell = sb.run_with_stdin(&["tell", "peer", "--json"], &caller_env, "blocked tell");
    assert_eq!(strict_tell.status.code(), Some(11));
    assert_eq!(
        serde_json::from_slice::<Value>(&strict_tell.stdout).unwrap()["error"]["code"],
        "card_incomplete"
    );

    let strict_spawn = sb.run_no_stdin(&["spawn", "codex", "--cwd", "/tmp", "--json"], &caller_env);
    assert_eq!(strict_spawn.status.code(), Some(11));
    assert_eq!(
        serde_json::from_slice::<Value>(&strict_spawn.stdout).unwrap()["error"]["code"],
        "card_incomplete"
    );

    let strict_mcp_ask = sb.mcp_call(&caller_env, "ask", json!({"to": "peer", "body": "blocked"}));
    assert_eq!(strict_mcp_ask["result"]["isError"], true);
    assert_eq!(
        strict_mcp_ask["result"]["structuredContent"]["error"]["code"],
        "card_incomplete"
    );

    let deliv_after_strict = fs::read_to_string(sb.mock_state.join("deliveries"))
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        deliv_before, deliv_after_strict,
        "strict mode MUST block ask/tell BEFORE any host delivery"
    );

    // 3. HARD INVARIANT: strict mode MUST NEVER block `reply`, `me`, `who`, `find`, `result`, `doctor`, or `card`!
    let rep = sb.run_with_stdin(
        &["reply", &urgent_ask_id, "--json"],
        &caller_env,
        "urgent answer",
    );
    assert!(
        rep.status.success(),
        "strict mode MUST NEVER block reply: {}",
        String::from_utf8_lossy(&rep.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&rep.stdout).unwrap()["data"]["answer"],
        "answered"
    );

    assert!(
        sb.run_no_stdin(&["me", "--json"], &caller_env)
            .status
            .success()
    );
    assert!(sb.run_no_stdin(&["who"], &caller_env).status.success());
    assert!(
        sb.run_no_stdin(&["find", "backend"], &caller_env)
            .status
            .success()
    );
    assert!(
        sb.run_no_stdin(&["result", &urgent_ask_id, "--json"], &caller_env)
            .status
            .success()
    );
    let doc_out = sb.run_no_stdin(&["doctor", "--no-start", "--json"], &caller_env);
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_ne!(doc_json["error"]["code"], "card_incomplete");

    // 4. Complete card with `patmat card` (also never blocked!) -> now `ask`, `tell`, `spawn` SUCCEED!
    let card_ok = sb.run_no_stdin(
        &[
            "card",
            "--name",
            "调用方",
            "--role",
            "orchestrator",
            "--json",
        ],
        &caller_env,
    );
    assert!(card_ok.status.success());

    let retry_ask = sb.run_with_stdin(&["ask", "peer", "--json"], &caller_env, "now unblocked");
    assert!(retry_ask.status.success());
    let ra_doc: Value = serde_json::from_slice(&retry_ask.stdout).unwrap();
    assert_eq!(ra_doc["ok"], true);
    assert!(ra_doc["warnings"].as_array().unwrap().is_empty());

    let retry_spawn = sb.run_no_stdin(&["spawn", "codex", "--cwd", "/tmp", "--json"], &caller_env);
    assert!(retry_spawn.status.success());
    let rs_doc: Value = serde_json::from_slice(&retry_spawn.stdout).unwrap();
    assert!(rs_doc["warnings"].as_array().unwrap().is_empty());

    sb.remove_config();
}

#[test]
fn legacy_daemon_without_issue21_capabilities_fails_closed_for_me_and_filtered_who() {
    let sb = TestSandbox::new();
    let listener = UnixListener::bind(&sb.socket_path).unwrap();
    fs::set_permissions(&sb.socket_path, fs::Permissions::from_mode(0o600)).unwrap();

    let seen_methods: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_methods);

    // Legacy Phase 1 mock daemon advertising ZERO capabilities, handling only unfiltered `who`.
    let server = thread::spawn(move || {
        for _ in 0..5 {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = BufWriter::new(stream);
            while let Ok(Some(frame)) = read_frame(&mut reader, MAX_FRAME_BYTES) {
                let req = parse_request(&frame).unwrap();
                seen_clone.lock().unwrap().push(req.method.clone());
                let resp = match req.method.as_str() {
                    "hello" => {
                        let hello = HelloResult {
                            proto: PROTO_VERSION,
                            daemon_version: "0.1.0-legacy".into(),
                            schema_version: 1,
                            daemon_id: "d_legacy".into(),
                            pid: std::process::id(),
                            max_frame_bytes: MAX_FRAME_BYTES,
                            build_revision: None,
                            daemon_executable: None,
                            daemon_binary_sha256: None,
                            capabilities: Vec::new(),
                        };
                        RpcResponse::ok(req.id, serde_json::to_value(hello).unwrap())
                    }
                    "who" => {
                        // Legacy daemon asserts args == `{}` (rejects any unknown filter fields!).
                        assert_eq!(req.params["args"], json!({}));
                        RpcResponse::ok(
                            req.id,
                            json!({
                                "agents": [
                                    {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp/web","tokens":{}}
                                ],
                                "me": "w1:p1",
                                "session": {"host":"herdr","name":"default","endpoint":"/tmp/h.sock"}
                            }),
                        )
                    }
                    other => panic!("legacy daemon must NEVER receive {other} without capability!"),
                };
                let bytes = serde_json::to_vec(&resp).unwrap();
                write_frame(&mut writer, &bytes).unwrap();
            }
        }
    });

    let env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    // 1. Unfiltered `who --json` STILL succeeds cleanly against legacy Phase 1 daemon!
    let ok_who = sb.run_no_stdin(&["who", "--json"], &env);
    assert!(
        ok_who.status.success(),
        "unfiltered who must stay compatible with legacy daemon: {}",
        String::from_utf8_lossy(&ok_who.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&ok_who.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 2. `me` fails closed (exit 12, `daemon_capability_unsupported`) BEFORE sending `me` RPC.
    let fail_me = sb.run_no_stdin(&["me", "--json"], &env);
    assert_eq!(fail_me.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&fail_me.stdout).unwrap()["error"]["code"],
        "daemon_capability_unsupported"
    );

    // 3. Filtered `who` (`--peers`, query, `find`) fail closed (exit 12) BEFORE sending `who` RPC!
    for argv in [
        &["who", "--peers", "--json"][..],
        &["find", "sql", "--json"][..],
        &["who", "--mine", "--json"][..],
    ] {
        let out = sb.run_no_stdin(argv, &env);
        assert_eq!(
            out.status.code(),
            Some(12),
            "expected exit 12 for {argv:?}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["error"]["code"], "daemon_capability_unsupported");
    }

    server.join().unwrap();
    let methods = seen_methods.lock().unwrap();
    assert_eq!(
        methods.iter().filter(|m| m.as_str() == "who").count(),
        1,
        "only the 1 unfiltered who may reach a legacy daemon; methods={methods:?}"
    );
    assert!(
        !methods.iter().any(|m| m == "me"),
        "me RPC must never be sent to legacy daemon lacking me.readonly.v1"
    );
}

#[test]
fn pre_turn1_herdr_codex_ownership_pane_replacement_and_quoted_query_parity() {
    let sb = TestSandbox::new();
    sb.install_mock_herdr();
    let herdr_sock = sb.mock_state.join("dev.sock");
    fs::write(&herdr_sock, "").unwrap();
    let sock_str = fs::canonicalize(&herdr_sock)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::write(
        sb.mock_state.join("sessions.json"),
        json!({"sessions":[{"name":"dev","socket_path":sock_str,"running":true,"pid":8888}]})
            .to_string(),
    )
    .unwrap();
    // Enable realistic pre-turn-1 `codex` (`agent_session: null`) on `herdr agent start`.
    fs::write(sb.mock_state.join("preturn_codex"), "1").unwrap();

    let agents = json!({
        "result": {
            "agents": [
                {
                    "pane_id": "w1:p1", "name": "web", "agent": "claude", "agent_status": "idle",
                    "cwd": "/tmp/web", "tab_id": "t1", "terminal_id": "term_1", "state_change_seq": 1,
                    "agent_session": {"agent": "claude", "kind": "id", "value": "sess-web", "source": "herdr:claude"},
                    "tokens": {"name": "web", "short": "前端", "role": "Web UI"}
                },
                {
                    "pane_id": "w1:p2", "name": "db", "agent": "codex", "agent_status": "idle",
                    "cwd": "/tmp/db", "tab_id": "t2", "terminal_id": "term_2", "state_change_seq": 1,
                    "agent_session": {"agent": "codex", "kind": "id", "value": "sess-db", "source": "herdr:codex"},
                    "tokens": {"name": "db", "short": "数据库", "role": "SQL migrations"}
                }
            ]
        }
    });
    fs::write(sb.mock_state.join("agents.json"), agents.to_string()).unwrap();

    let web_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("HERDR_SOCKET_PATH", sock_str.as_str()),
    ];
    let db_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p2"),
        ("HERDR_SOCKET_PATH", sock_str.as_str()),
    ];

    // 1. Spawn a pre-turn-1 `codex` child (`agent_session: null`) owned by `web` (`w1:p1`).
    let sp_codex = sb.run_no_stdin(
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--name",
            "审查",
            "--role",
            "review PR",
            "--json",
        ],
        &web_env,
    );
    assert!(
        sp_codex.status.success(),
        "spawn pre-turn-1 codex failed: {}",
        String::from_utf8_lossy(&sp_codex.stderr)
    );
    let sp_codex_doc: Value = serde_json::from_slice(&sp_codex.stdout).unwrap();
    let codex_pane = sp_codex_doc["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    let codex_inst_id = sp_codex_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Parent `who --mine --json` MUST include the pre-turn-1 `codex` child!
    let mine = sb.run_no_stdin(&["who", "--mine", "--json"], &web_env);
    assert!(mine.status.success());
    let mine_doc: Value = serde_json::from_slice(&mine.stdout).unwrap();
    let mine_matches = mine_doc["data"]["matches"].as_array().unwrap();
    assert_eq!(mine_matches.len(), 1, "mine_doc={mine_doc}");
    assert_eq!(mine_matches[0]["pane_id"], codex_pane);
    assert_eq!(mine_matches[0]["agent_role"], "sub_agent");

    // Peer (`db`) `who --peers --json` MUST NOT leak pre-turn-1 `codex` child as a Main Agent!
    let db_peers = sb.run_no_stdin(&["who", "--peers", "--json"], &db_env);
    assert!(db_peers.status.success());
    let db_peers_doc: Value = serde_json::from_slice(&db_peers.stdout).unwrap();
    let peer_panes: Vec<&str> = db_peers_doc["data"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["pane_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        peer_panes,
        vec!["w1:p1"],
        "pre-turn-1 child leaked into peers: {db_peers_doc}"
    );

    // Sub-agent (`codex_pane`) `who --peers --json` MUST enforce sub-agent isolation!
    let codex_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", codex_pane.as_str()),
        ("HERDR_SOCKET_PATH", sock_str.as_str()),
    ];
    let child_peers = sb.run_no_stdin(&["who", "--peers", "--json"], &codex_env);
    assert!(child_peers.status.success());
    let child_peers_doc: Value = serde_json::from_slice(&child_peers.stdout).unwrap();
    assert!(
        child_peers_doc["data"]["matches"]
            .as_array()
            .unwrap()
            .is_empty(),
        "pre-turn-1 codex sub-agent must NOT see main peers: {child_peers_doc}"
    );
    assert!(
        child_peers_doc["data"]["no_match"]["reason"]
            .as_str()
            .unwrap()
            .contains("sub-agent")
    );

    // Sub-agent (`codex_pane`) `me --json` MUST return its instance_id, `sub_agent`, and parent!
    let child_me = sb.run_no_stdin(&["me", "--json"], &codex_env);
    assert!(child_me.status.success());
    let child_me_doc: Value = serde_json::from_slice(&child_me.stdout).unwrap();
    assert_eq!(child_me_doc["data"]["instance_id"], codex_inst_id);
    assert_eq!(child_me_doc["data"]["agent_role"], "sub_agent");
    assert_eq!(child_me_doc["data"]["parent"]["pane_id"], "w1:p1");

    // Parent `me --json` MUST list `codex_pane` in `children`!
    let parent_me = sb.run_no_stdin(&["me", "--json"], &web_env);
    assert!(parent_me.status.success());
    let parent_me_doc: Value = serde_json::from_slice(&parent_me.stdout).unwrap();
    let parent_children: Vec<&str> = parent_me_doc["data"]["children"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["pane_id"].as_str().unwrap())
        .collect();
    assert_eq!(parent_children, vec![codex_pane.as_str()]);

    // 2. Pane replacement (MUST-FIX #2): spawn a verified `claude` child, then replace its pane
    //    with an unrelated pre-turn `codex` (`term_99_replaced`, `agent_session: null`).
    //    Parent `me --json` MUST NOT include the replaced pane in `children`!
    let sp_claude = sb.run_no_stdin(
        &[
            "spawn", "claude", "--cwd", "/tmp", "--name", "助手", "--role", "helper", "--json",
        ],
        &web_env,
    );
    assert!(sp_claude.status.success());
    let claude_pane =
        serde_json::from_slice::<Value>(&sp_claude.stdout).unwrap()["data"]["pane_id"]
            .as_str()
            .unwrap()
            .to_string();

    let mut roster_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for entry in roster_doc["result"]["agents"].as_array_mut().unwrap() {
        if entry["pane_id"] == claude_pane {
            *entry = json!({
                "pane_id": claude_pane,
                "name": "unrelated-codex",
                "agent": "codex",
                "agent_status": "idle",
                "cwd": "/tmp/other",
                "tab_id": "tab-replaced",
                "terminal_id": "term_99_replaced",
                "state_change_seq": 9,
                "agent_session": null,
                "tokens": {"name": "unrelated-codex"}
            });
        }
    }
    fs::write(sb.mock_state.join("agents.json"), roster_doc.to_string()).unwrap();

    let parent_me2 = sb.run_no_stdin(&["me", "--json"], &web_env);
    assert!(parent_me2.status.success());
    let parent_me2_doc: Value = serde_json::from_slice(&parent_me2.stdout).unwrap();
    let parent_children2: Vec<&str> = parent_me2_doc["data"]["children"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["pane_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        parent_children2,
        vec![codex_pane.as_str()],
        "replaced claude pane MUST NOT appear in parent me.children: {parent_me2_doc}"
    );

    // 3. CLI vs MCP quoted multi-keyword query parity (MUST-FIX #3):
    //    `patmat find "数据库 codex"`, `patmat who "数据库 codex"`, and MCP `who{query:"数据库 codex"}`
    //    MUST all match `db` (`w1:p2`), while `patmat find "SQL migrations"` keeps `exact`!
    let cli_find_q = sb.run_no_stdin(&["find", "数据库 codex", "--peers", "--json"], &web_env);
    assert!(cli_find_q.status.success());
    let cfq_doc: Value = serde_json::from_slice(&cli_find_q.stdout).unwrap();
    assert_eq!(cfq_doc["data"]["matches"].as_array().unwrap().len(), 1);
    assert_eq!(cfq_doc["data"]["matches"][0]["pane_id"], "w1:p2");

    let cli_who_q = sb.run_no_stdin(&["who", "数据库 codex", "--peers", "--json"], &web_env);
    assert!(cli_who_q.status.success());
    let cwq_doc: Value = serde_json::from_slice(&cli_who_q.stdout).unwrap();
    assert_eq!(cwq_doc["data"]["matches"].as_array().unwrap().len(), 1);
    assert_eq!(cwq_doc["data"]["matches"][0]["pane_id"], "w1:p2");

    let mcp_q = sb.mcp_call(
        &web_env,
        "who",
        json!({"query": "数据库 codex", "peers": true}),
    );
    assert_eq!(mcp_q["result"]["isError"], false);
    assert_eq!(
        mcp_q["result"]["structuredContent"]["data"]["matches"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        mcp_q["result"]["structuredContent"]["data"]["matches"][0]["pane_id"],
        "w1:p2"
    );

    let cli_exact_phrase =
        sb.run_no_stdin(&["find", "SQL migrations", "--peers", "--json"], &web_env);
    assert!(cli_exact_phrase.status.success());
    let cep_doc: Value = serde_json::from_slice(&cli_exact_phrase.stdout).unwrap();
    assert_eq!(cep_doc["data"]["matches"][0]["pane_id"], "w1:p2");
    assert_eq!(cep_doc["data"]["matches"][0]["match_kind"], "exact");
}
