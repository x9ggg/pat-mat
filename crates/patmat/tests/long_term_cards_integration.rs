//! End-to-end integration tests for Phase 2 Issue #22 (Long-Term Cards & Rename).
//!
//! Verifies through the compiled `patmat-rs` binary and isolated SQLite/mock-host sandboxes:
//! 1. Main Agent `card --remember` / `card --forget` (CLI + MCP) across BOTH `herdr` and `hc`,
//!    with real `git init` + `git worktree add` + symlink + subdirectory + CLI-kind isolation,
//!    ordinary `card` never overwriting saved long-term cards, and `--forget` never rewritten.
//! 2. New Main Agent auto-restore (`full_name` + `short` + `role`, fresh `instance_id`, NEVER
//!    `doing`/old identity/open requests), conflict fallback to default name when another live
//!    agent occupies the remembered name, same-pane restart clearing stale `doing`, and direct
//!    `card --doing` merge before any `who`.
//! 3. Strict read-only `me` guarantee: calling `me` on a fresh Main Agent with a saved long-term
//!    card performs ZERO SQLite writes and ZERO host mutations.
//! 4. Sub-agent hard isolation: spawned sub-agents get `not_authorized` (exit 9) on `--remember`
//!    and `--forget`, can still run ordinary `card`, and NEVER restore Main Agent long-term cards.
//! 5. Same-instance rename continuity (parent with active sub-agents + peer/child open asks) vs
//!    same-name replacement / restart isolation (`not_recipient`, `not_parent`, `not_authorized`).
//! 6. Legacy daemon fail-closed capability check (`card.long_term.v1`, exit 12) for `--remember`
//!    and `--forget` while preserving Phase 1 ordinary `card` wire compatibility.

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use patmat_proto::{MAX_FRAME_BYTES, read_frame, write_frame};
use patmat_store::{LongTermCardKey, Store};
use serde_json::{Value, json};
use tempfile::TempDir;

struct Sandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    root_path: PathBuf,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    config_dir: PathBuf,
    socket_path: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pmint22-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .unwrap();
        fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let root_path = root.path().to_path_buf();
        let bin_dir = root_path.join("bin");
        let home_dir = root_path.join("home");
        let mock_state = root_path.join("mock-state");
        let state_dir = root_path.join("daemon-state");
        let config_dir = root_path.join("config");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        Sandbox {
            _root: root,
            _sock_dir: sock_dir,
            root_path,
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
        c.env("PATMAT_SOCKET", &self.socket_path);
        c.env("PATMAT_CONFIG_DIR", &self.config_dir);
        c
    }

    fn run_no_stdin(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut c = self.cmd(args);
        for &(k, v) in envs {
            c.env(k, v);
        }
        c.stdin(Stdio::null()).output().unwrap()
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
            "params": { "name": tool, "arguments": arguments }
        });
        let out = self.run_with_stdin(&["mcp"], envs, &format!("{req}\n"));
        assert!(
            out.status.success(),
            "mcp exited {:?}: stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let line = stdout.lines().next().expect("mcp response line");
        serde_json::from_str(line).unwrap()
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"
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
      rename)
        pane=$1 newname=$2
        taken=$(jq -r --arg p "$pane" --arg n "$newname" '[.result.agents[] | select(.pane_id != $p and .name == $n)] | length' "$state/agents.json")
        if [ "$taken" -gt 0 ]; then
          printf '{"error":{"code":"agent_name_taken","message":"another agent is named %s"}}\n' "$newname" >&2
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
        printf '❯ \n'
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
        cwd_for_pane=$(cat "$state/cwd_for_${pane}" 2>/dev/null || echo "/tmp")
        sess="sess-spawn-${pane}-${name}"
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$name" --arg k "$kind" --arg c "$cwd_for_pane" --arg t "$tab_for_pane" --arg s "$sess" \
          '.result.agents += [{"pane_id":$p,"name":$n,"agent":$k,"agent_status":"idle","cwd":$c,"tab_id":$t,"terminal_id":("term-" + $p),"state_change_seq":1,"agent_session":{"agent":$k,"kind":"id","source":("herdr:" + $k),"value":$s},"tokens":{"name":$n}}]' \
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
              kv=$2; k=${kv%%=*}; v=${kv#*=}
              jq --arg p "$pane" --arg k "$k" --arg v "$v" '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp.2"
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
        seq=$(cat "$state/tab_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/tab_seq"
        tab_id="tab-new-${seq}"
        pane_id="w1:p$((80 + seq))"
        printf '%s\n' "$tab_id" >"$state/tab_for_${pane_id}"
        printf '%s\n' "$cwd" >"$state/cwd_for_${pane_id}"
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
      list)
        printf '{"result":{"tabs":[]}}\n'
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
  read)
    printf '❯ \n'
    ;;
  kill|rm)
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

    fn stop_daemon(&self) {
        for _ in 0..10 {
            let out = self.cmd(&["daemon", "stop"]).output();
            if matches!(out, Ok(ref o) if o.status.success()) {
                return;
            }
            if !self.socket_path.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(40));
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "patmat-test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "patmat-test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn create_git_repo_and_worktree(root: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let repo_main = root.join("payments");
    let repo_sub = repo_main.join("services/api");
    let repo_wt = root.join("payments-wt");
    let repo_wt_link = root.join("payments-wt-link");
    fs::create_dir_all(&repo_sub).unwrap();
    run_git(&repo_main, &["init", "-b", "main"]);
    fs::write(repo_main.join("README.md"), "payments\n").unwrap();
    run_git(&repo_main, &["add", "README.md"]);
    run_git(&repo_main, &["commit", "-m", "initial"]);
    run_git(
        &repo_main,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            repo_wt.to_str().unwrap(),
        ],
    );
    symlink(&repo_wt, &repo_wt_link).unwrap();
    (repo_main, repo_sub, repo_wt, repo_wt_link)
}

fn seed_host_state(sb: &Sandbox, use_herdr: bool, entries: Value) {
    if use_herdr {
        fs::write(
            sb.mock_state.join("agents.json"),
            json!({ "result": { "agents": entries } }).to_string(),
        )
        .unwrap();
    } else {
        fs::write(
            sb.mock_state.join("terminals.json"),
            json!({ "result": { "terminals": entries } }).to_string(),
        )
        .unwrap();
    }
}

fn make_herdr_agent(
    pane: &str,
    name: Option<&str>,
    kind: &str,
    cwd: &str,
    sess: &str,
    tokens: Value,
) -> Value {
    json!({
        "pane_id": pane,
        "name": name,
        "agent": kind,
        "agent_status": "idle",
        "cwd": cwd,
        "state_change_seq": 1,
        "agent_session": { "value": sess },
        "tokens": tokens
    })
}

fn make_hc_terminal(
    addr: &str,
    kind: &str,
    cwd: &str,
    pid: u32,
    created_ms: i64,
    labels: Value,
) -> Value {
    json!({
        "address": addr,
        "name": addr,
        "state": "live",
        "reported": true,
        "turn": 1,
        "pid": pid,
        "created_ms": created_ms,
        "cwd": cwd,
        "foreground": { "name": kind, "cwd": cwd },
        "status": { "app": kind, "state": "idle" },
        "labels": labels
    })
}

fn run_remember_isolation_and_forget_matrix(use_herdr: bool) {
    let sb = Sandbox::new();
    if use_herdr {
        sb.install_mock_herdr();
    } else {
        sb.install_mock_hc();
    }
    let (repo_main, repo_sub, repo_wt, repo_wt_link) = create_git_repo_and_worktree(&sb.root_path);
    let canon_main = fs::canonicalize(&repo_main)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let canon_wt = fs::canonicalize(&repo_wt)
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let (p_main, p_wt, p_codex, p_main2, p_main3, p_wt2) = if use_herdr {
        ("w1:p1", "w1:p2", "w1:p3", "w1:p4", "w1:p5", "w1:p6")
    } else {
        ("t1", "t2", "t3", "t4", "t5", "t6")
    };
    let env_for = |pane: &str| -> Vec<(&'static str, String)> {
        if use_herdr {
            vec![
                ("HERDR_ENV", "1".into()),
                ("HERDR_PANE_ID", pane.to_string()),
            ]
        } else {
            vec![
                ("HERDR_ENV", "0".into()),
                ("HC_TERMINAL_ID", pane.to_string()),
            ]
        }
    };

    // Initial online Main Agents:
    // - p_main: claude in repo_sub (subdirectory of main repo)
    // - p_wt: claude in repo_wt_link (symlink to linked worktree of same repo)
    // - p_codex: codex in repo_main (different CLI at same location as p_main)
    let initial = if use_herdr {
        json!([
            make_herdr_agent(
                p_main,
                None,
                "claude",
                repo_sub.to_str().unwrap(),
                "sess-main-1",
                json!({})
            ),
            make_herdr_agent(
                p_wt,
                None,
                "claude",
                repo_wt_link.to_str().unwrap(),
                "sess-wt-1",
                json!({})
            ),
            make_herdr_agent(
                p_codex,
                None,
                "codex",
                repo_main.to_str().unwrap(),
                "sess-codex-1",
                json!({})
            )
        ])
    } else {
        json!([
            make_hc_terminal(
                p_main,
                "claude",
                repo_sub.to_str().unwrap(),
                51001,
                1700001001,
                json!({})
            ),
            make_hc_terminal(
                p_wt,
                "claude",
                repo_wt_link.to_str().unwrap(),
                51002,
                1700001002,
                json!({})
            ),
            make_hc_terminal(
                p_codex,
                "codex",
                repo_main.to_str().unwrap(),
                51003,
                1700001003,
                json!({})
            )
        ])
    };
    seed_host_state(&sb, use_herdr, initial);

    let e_main = env_for(p_main);
    let e_main_ref: Vec<(&str, &str)> = e_main.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let e_wt = env_for(p_wt);
    let e_wt_ref: Vec<(&str, &str)> = e_wt.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let e_codex = env_for(p_codex);
    let e_codex_ref: Vec<(&str, &str)> = e_codex.iter().map(|(k, v)| (*k, v.as_str())).collect();

    // 0. Mutual exclusion of `--remember` and `--forget` (CLI exit 2 + MCP invalid_argument).
    let both_cli = sb.run_no_stdin(&["card", "--remember", "--forget", "--json"], &e_main_ref);
    assert_eq!(both_cli.status.code(), Some(2));
    let both_mcp = sb.mcp_call(
        &e_main_ref,
        "card",
        json!({"remember": true, "forget": true}),
    );
    assert_eq!(both_mcp["result"]["isError"], true);
    assert_eq!(
        both_mcp["result"]["structuredContent"]["error"]["code"],
        "invalid_argument"
    );

    // 1. Main Agent A explicitly saves long-term card via CLI `--remember` (with doing!).
    let rem_out = sb.run_no_stdin(
        &[
            "card",
            "--full-name",
            "payments",
            "--name",
            "支付",
            "--role",
            "负责支付网关",
            "--doing",
            "修超时",
            "--remember",
            "--json",
        ],
        &e_main_ref,
    );
    assert!(
        rem_out.status.success(),
        "remember failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rem_out.stdout),
        String::from_utf8_lossy(&rem_out.stderr)
    );
    let rem_doc: Value = serde_json::from_slice(&rem_out.stdout).unwrap();
    let inst_main_1 = rem_doc["data"]["instance_id"].as_str().unwrap().to_string();
    assert_eq!(rem_doc["data"]["full_name"], "payments");
    assert_eq!(rem_doc["data"]["short"], "支付");
    assert_eq!(rem_doc["data"]["role"], "负责支付网关");
    assert_eq!(rem_doc["data"]["doing"], "修超时");
    assert_eq!(rem_doc["data"]["long_term_card"]["action"], "remembered");
    assert_eq!(
        rem_doc["data"]["long_term_card"]["project_root"],
        canon_main
    );
    assert_eq!(
        rem_doc["data"]["long_term_card"]["worktree_root"],
        canon_main
    );
    assert_eq!(rem_doc["data"]["long_term_card"]["kind"], "claude");
    assert!(
        rem_doc["data"]["long_term_card"].get("doing").is_none(),
        "long_term_card summary must never contain doing"
    );

    // 2. Ordinary `card` updates ONLY current instance, NEVER overwrites saved long-term card!
    let ord_out = sb.run_no_stdin(
        &[
            "card",
            "--name",
            "临时名",
            "--role",
            "临时排查",
            "--doing",
            "看日志",
            "--json",
        ],
        &e_main_ref,
    );
    assert!(ord_out.status.success());
    let ord_doc: Value = serde_json::from_slice(&ord_out.stdout).unwrap();
    assert_eq!(ord_doc["data"]["short"], "临时名");
    assert_eq!(ord_doc["data"]["role"], "临时排查");
    assert_eq!(ord_doc["data"]["doing"], "看日志");
    assert!(ord_doc["data"].get("long_term_card").is_none());

    // 3. Linked worktree Main Agent B (`p_wt`, same repo, different worktree) and Codex (`p_codex`,
    //    same dir, different CLI) run `who` -> NEITHER inherits p_main's long-term card!
    let who_wt = sb.run_no_stdin(&["who", "--json"], &e_wt_ref);
    assert!(who_wt.status.success());
    let who_wt_arr: Value = serde_json::from_slice(&who_wt.stdout).unwrap();
    let wt_entry = who_wt_arr
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == p_wt)
        .unwrap();
    assert_ne!(wt_entry["name"].as_str(), Some("payments"));
    assert!(wt_entry["tokens"].get("role").is_none());
    let codex_entry = who_wt_arr
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == p_codex)
        .unwrap();
    assert_ne!(codex_entry["name"].as_str(), Some("payments"));
    assert!(codex_entry["tokens"].get("role").is_none());

    // 4. Linked worktree Main Agent B saves its OWN long-term card via MCP `card` tool!
    let mcp_wt_rem = sb.mcp_call(
        &e_wt_ref,
        "card",
        json!({
            "full_name": "payments-wt",
            "name": "分支",
            "role": "特性分支",
            "doing": "写代码",
            "remember": true
        }),
    );
    assert_eq!(
        mcp_wt_rem["result"]["isError"], false,
        "mcp card remember failed: {mcp_wt_rem}"
    );
    let wt_ltc = &mcp_wt_rem["result"]["structuredContent"]["data"]["long_term_card"];
    assert_eq!(wt_ltc["action"], "remembered");
    assert_eq!(wt_ltc["project_root"], canon_main);
    assert_eq!(wt_ltc["worktree_root"], canon_wt);
    assert_eq!(wt_ltc["kind"], "claude");
    assert_eq!(wt_ltc["full_name"], "payments-wt");

    // 5. Main Agent A exits; new Main Agent A2 (`p_main2`) comes online at `repo_main` (`claude`).
    let after_a_exit = if use_herdr {
        json!([
            make_herdr_agent(
                p_wt,
                Some("payments-wt"),
                "claude",
                repo_wt_link.to_str().unwrap(),
                "sess-wt-1",
                json!({"name": "payments-wt", "short": "分支", "role": "特性分支"})
            ),
            make_herdr_agent(
                p_codex,
                None,
                "codex",
                repo_main.to_str().unwrap(),
                "sess-codex-1",
                json!({})
            ),
            make_herdr_agent(
                p_main2,
                None,
                "claude",
                repo_main.to_str().unwrap(),
                "sess-main-2",
                json!({})
            )
        ])
    } else {
        json!([
            make_hc_terminal(
                p_wt,
                "claude",
                repo_wt_link.to_str().unwrap(),
                51002,
                1700001002,
                json!({"patmat.name": "payments-wt", "patmat.short": "分支", "patmat.role": "特性分支"})
            ),
            make_hc_terminal(
                p_codex,
                "codex",
                repo_main.to_str().unwrap(),
                51003,
                1700001003,
                json!({})
            ),
            make_hc_terminal(
                p_main2,
                "claude",
                repo_main.to_str().unwrap(),
                51004,
                1700001004,
                json!({})
            )
        ])
    };
    seed_host_state(&sb, use_herdr, after_a_exit);

    let e_main2 = env_for(p_main2);
    let e_main2_ref: Vec<(&str, &str)> = e_main2.iter().map(|(k, v)| (*k, v.as_str())).collect();

    // 5a. STRICT READ-ONLY `me` check: `me` on fresh A2 MUST NOT write SQLite or mutate host!
    let log_file = sb
        .mock_state
        .join(if use_herdr { "herdr.log" } else { "hc.log" });
    let _ = fs::remove_file(&log_file);
    let me_before = sb.run_no_stdin(&["me", "--json"], &e_main2_ref);
    assert!(me_before.status.success());
    let me_before_doc: Value = serde_json::from_slice(&me_before.stdout).unwrap();
    assert!(
        me_before_doc["data"]["instance_id"].is_null(),
        "me MUST NOT reconcile/insert a new instance in SQLite: {me_before_doc}"
    );
    let me_log = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        !me_log.contains("rename")
            && !me_log.contains("report-metadata")
            && !me_log.contains("label "),
        "me MUST NEVER trigger host card writes: {me_log}"
    );

    // 5b. Colleague runs `patmat find 支付网关 --json` -> atomically restores A2's remembered
    //     name + short + role (NOT ordinary `card`'s temporary "临时名"/"临时排查", NEVER `doing`!),
    //     assigns a fresh `instance_id`, and immediately finds A2!
    let find_out = sb.run_no_stdin(&["find", "支付网关", "--json"], &e_codex_ref);
    assert!(
        find_out.status.success(),
        "find failed: {}",
        String::from_utf8_lossy(&find_out.stderr)
    );
    let find_doc: Value = serde_json::from_slice(&find_out.stdout).unwrap();
    let matches = find_doc["data"]["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1, "expected restored A2 match: {find_doc}");
    assert_eq!(matches[0]["pane_id"], p_main2);
    assert_eq!(matches[0]["full_name"], "payments");
    assert_eq!(matches[0]["short"], "支付");
    assert_eq!(matches[0]["role"], "负责支付网关");
    assert!(
        matches[0]["doing"].is_null(),
        "restored Main Agent MUST NEVER inherit doing: {find_doc}"
    );

    let me_after = sb.run_no_stdin(&["me", "--json"], &e_main2_ref);
    assert!(me_after.status.success());
    let me_after_doc: Value = serde_json::from_slice(&me_after.stdout).unwrap();
    let inst_main_2 = me_after_doc["data"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        inst_main_2, inst_main_1,
        "new Main Agent MUST receive a brand new instance_id"
    );

    // 6. Main Agent A2 explicitly forgets its long-term card (`--forget`), idempotent second call,
    //    and subsequent ordinary `card` MUST NOT re-write `long_term_cards`!
    let forget1 = sb.run_no_stdin(&["card", "--forget", "--json"], &e_main2_ref);
    assert!(forget1.status.success());
    let forget1_doc: Value = serde_json::from_slice(&forget1.stdout).unwrap();
    assert_eq!(forget1_doc["data"]["long_term_card"]["action"], "forgotten");
    assert_eq!(forget1_doc["data"]["full_name"], "payments");
    assert_eq!(forget1_doc["data"]["short"], "支付");

    let forget2 = sb.mcp_call(&e_main2_ref, "card", json!({"forget": true}));
    assert_eq!(forget2["result"]["isError"], false);
    assert_eq!(
        forget2["result"]["structuredContent"]["data"]["long_term_card"]["action"],
        "not_found"
    );

    let post_forget_card = sb.run_no_stdin(
        &[
            "card",
            "--name",
            "遗忘后",
            "--role",
            "临时职责",
            "--doing",
            "测试",
            "--json",
        ],
        &e_main2_ref,
    );
    assert!(post_forget_card.status.success());

    // 7. A2 and B exit; fresh A3 (`repo_main`) and fresh B2 (`repo_wt`) start ->
    //    A3 MUST NOT restore (forgotten!), while B2 MUST restore `payments-wt` (isolated worktree!).
    let after_forget_restart = if use_herdr {
        json!([
            make_herdr_agent(
                p_codex,
                None,
                "codex",
                repo_main.to_str().unwrap(),
                "sess-codex-1",
                json!({})
            ),
            make_herdr_agent(
                p_main3,
                None,
                "claude",
                repo_main.to_str().unwrap(),
                "sess-main-3",
                json!({})
            ),
            make_herdr_agent(
                p_wt2,
                None,
                "claude",
                repo_wt.to_str().unwrap(),
                "sess-wt-2",
                json!({})
            )
        ])
    } else {
        json!([
            make_hc_terminal(
                p_codex,
                "codex",
                repo_main.to_str().unwrap(),
                51003,
                1700001003,
                json!({})
            ),
            make_hc_terminal(
                p_main3,
                "claude",
                repo_main.to_str().unwrap(),
                51005,
                1700001005,
                json!({})
            ),
            make_hc_terminal(
                p_wt2,
                "claude",
                repo_wt.to_str().unwrap(),
                51006,
                1700001006,
                json!({})
            )
        ])
    };
    seed_host_state(&sb, use_herdr, after_forget_restart);

    let who_final = sb.run_no_stdin(&["who", "--json"], &e_codex_ref);
    assert!(who_final.status.success());
    let who_final_arr: Value = serde_json::from_slice(&who_final.stdout).unwrap();
    let a3 = who_final_arr
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == p_main3)
        .unwrap();
    assert_ne!(
        a3["name"].as_str(),
        Some("payments"),
        "forgotten long-term card must not restore or be rewritten by ordinary card: {a3}"
    );
    assert!(a3["tokens"].get("short").is_none());
    assert!(a3["tokens"].get("role").is_none());

    let b2 = who_final_arr
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == p_wt2)
        .unwrap();
    assert_eq!(b2["name"], "payments-wt");
    assert_eq!(b2["tokens"]["short"], "分支");
    assert_eq!(b2["tokens"]["role"], "特性分支");
    assert!(b2["tokens"].get("doing").is_none());

    // 8. Verify SQLite directly: `repo_main` forgotten, `repo_wt` intact and survives cleanup!
    sb.stop_daemon();
    let mut store = Store::open(&sb.state_dir, 9_999_999_999).unwrap();
    store.run_cleanup(9_999_999_999_999).unwrap();
    let k_main = LongTermCardKey::resolve_from_cwd(repo_main.to_str().unwrap(), "claude").unwrap();
    let k_wt = LongTermCardKey::resolve_from_cwd(repo_wt.to_str().unwrap(), "claude").unwrap();
    assert!(store.get_long_term_card(&k_main).unwrap().is_none());
    let wt_rec = store.get_long_term_card(&k_wt).unwrap().unwrap();
    assert_eq!(wt_rec.full_name, "payments-wt");
    assert_eq!(wt_rec.short.as_deref(), Some("分支"));
    assert_eq!(wt_rec.role.as_deref(), Some("特性分支"));
}

#[test]
fn remember_ordinary_card_no_overwrite_worktree_cli_isolation_and_forget_herdr() {
    run_remember_isolation_and_forget_matrix(true);
}

#[test]
fn remember_ordinary_card_no_overwrite_worktree_cli_isolation_and_forget_hc() {
    run_remember_isolation_and_forget_matrix(false);
}

fn run_collision_fallback_and_restart_matrix(use_herdr: bool) {
    let sb = Sandbox::new();
    if use_herdr {
        sb.install_mock_herdr();
    } else {
        sb.install_mock_hc();
    }
    let repo_dir = sb.root_path.join("orders");
    fs::create_dir_all(&repo_dir).unwrap();
    let cwd = repo_dir.to_str().unwrap();

    let (p1, p2, p3) = if use_herdr {
        ("w1:p1", "w1:p2", "w1:p3")
    } else {
        ("t1", "t2", "t3")
    };
    let env_for = |pane: &str| -> Vec<(&'static str, String)> {
        if use_herdr {
            vec![
                ("HERDR_ENV", "1".into()),
                ("HERDR_PANE_ID", pane.to_string()),
            ]
        } else {
            vec![
                ("HERDR_ENV", "0".into()),
                ("HC_TERMINAL_ID", pane.to_string()),
            ]
        }
    };
    let e1 = env_for(p1);
    let e1_ref: Vec<(&str, &str)> = e1.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let e2 = env_for(p2);
    let e2_ref: Vec<(&str, &str)> = e2.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let e3 = env_for(p3);
    let e3_ref: Vec<(&str, &str)> = e3.iter().map(|(k, v)| (*k, v.as_str())).collect();

    // 1. Main Agent 1 remembers `orders` + `"订单"` + `"订单核心"`, with `doing = "旧任务"`.
    seed_host_state(
        &sb,
        use_herdr,
        if use_herdr {
            json!([make_herdr_agent(
                p1,
                None,
                "claude",
                cwd,
                "sess-1",
                json!({})
            )])
        } else {
            json!([make_hc_terminal(
                p1,
                "claude",
                cwd,
                52001,
                1700002001,
                json!({})
            )])
        },
    );
    let c1 = sb.run_no_stdin(
        &[
            "card",
            "--full-name",
            "orders",
            "--name",
            "订单",
            "--role",
            "订单核心",
            "--doing",
            "旧任务",
            "--remember",
            "--json",
        ],
        &e1_ref,
    );
    assert!(c1.status.success());
    let inst_1 = serde_json::from_slice::<Value>(&c1.stdout).unwrap()["data"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. COLLISION: while p1 is STILL online owning `orders`, p2 starts fresh at the same location.
    seed_host_state(
        &sb,
        use_herdr,
        if use_herdr {
            json!([
                make_herdr_agent(
                    p1,
                    Some("orders"),
                    "claude",
                    cwd,
                    "sess-1",
                    json!({"name": "orders", "short": "订单", "role": "订单核心", "doing": "旧任务"})
                ),
                make_herdr_agent(p2, None, "claude", cwd, "sess-2", json!({}))
            ])
        } else {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            json!([
                make_hc_terminal(
                    p1,
                    "claude",
                    cwd,
                    52001,
                    1700002001,
                    json!({"patmat.name": "orders", "patmat.short": "订单", "patmat.role": "订单核心", "patmat.doing": "旧任务", "patmat.doing_at": now_ms.to_string()})
                ),
                make_hc_terminal(p2, "claude", cwd, 52002, 1700002002, json!({}))
            ])
        },
    );

    let who_text = sb.run_no_stdin(&["who"], &e2_ref);
    assert!(who_text.status.success());
    let stderr = String::from_utf8_lossy(&who_text.stderr);
    assert!(
        stderr.contains("orders") && stderr.contains("default name"),
        "expected collision fallback warning on stderr, got: {stderr}"
    );

    let who_json = sb.run_no_stdin(&["who", "--json"], &e2_ref);
    assert!(who_json.status.success());
    let arr: Value = serde_json::from_slice(&who_json.stdout).unwrap();
    let live_p1 = arr
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == p1)
        .unwrap();
    let live_p2 = arr
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == p2)
        .unwrap();
    // p1 MUST be completely untouched!
    assert_eq!(live_p1["name"], "orders");
    assert_eq!(live_p1["tokens"]["short"], "订单");
    assert_eq!(live_p1["tokens"]["role"], "订单核心");
    assert_eq!(live_p1["tokens"]["doing"], "旧任务");
    // p2 MUST fall back to default name (`orders-2`) and NOT copy conflicting long-term short/role!
    assert_eq!(live_p2["name"], "orders-2");
    assert!(live_p2["tokens"].get("short").is_none());
    assert!(live_p2["tokens"].get("role").is_none());
    assert!(live_p2["tokens"].get("doing").is_none());

    // 3. SAME-PANE RESTART WITH REMEMBERED CARD:
    //    p1 temporarily had stale short/role/doing and restarts on the SAME pane (new incarnation!).
    //    Must get a brand new `instance_id`, restore remembered `(orders, 订单, 订单核心)`, and WIPE `doing`!
    seed_host_state(
        &sb,
        use_herdr,
        if use_herdr {
            json!([make_herdr_agent(
                p1,
                Some("orders"),
                "claude",
                cwd,
                "sess-1-RESTARTED",
                json!({"name": "orders", "short": "临时", "role": "临时活", "doing": "重启前旧任务"})
            )])
        } else {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            json!([make_hc_terminal(
                p1,
                "claude",
                cwd,
                52099,
                1700002099,
                json!({"patmat.name": "orders", "patmat.short": "临时", "patmat.role": "临时活", "patmat.doing": "重启前旧任务", "patmat.doing_at": now_ms.to_string()})
            )])
        },
    );
    let who_restart = sb.run_no_stdin(&["who", "--json"], &e1_ref);
    assert!(who_restart.status.success());
    let arr_r: Value = serde_json::from_slice(&who_restart.stdout).unwrap();
    let restarted = &arr_r.as_array().unwrap()[0];
    assert_eq!(restarted["name"], "orders");
    assert_eq!(restarted["tokens"]["short"], "订单");
    assert_eq!(restarted["tokens"]["role"], "订单核心");
    assert!(
        restarted["tokens"].get("doing").is_none(),
        "restarted pane MUST wipe stale doing: {restarted}"
    );
    let me_r = sb.run_no_stdin(&["me", "--json"], &e1_ref);
    let inst_1_restarted =
        serde_json::from_slice::<Value>(&me_r.stdout).unwrap()["data"]["instance_id"]
            .as_str()
            .unwrap()
            .to_string();
    assert_ne!(inst_1_restarted, inst_1);

    // 4. DIRECT `card --doing "直接干活"` ON NEW MAIN AGENT (BEFORE ANY `who`):
    //    p1 exits, fresh p3 starts at `cwd` and immediately runs `patmat card --doing "直接干活"`.
    //    Must restore `orders` + `"订单"` + `"订单核心"` while setting `doing = "直接干活"`.
    seed_host_state(
        &sb,
        use_herdr,
        if use_herdr {
            json!([make_herdr_agent(
                p3,
                None,
                "claude",
                cwd,
                "sess-3",
                json!({})
            )])
        } else {
            json!([make_hc_terminal(
                p3,
                "claude",
                cwd,
                52003,
                1700002003,
                json!({})
            )])
        },
    );
    let direct_card = sb.run_no_stdin(&["card", "--doing", "直接干活", "--json"], &e3_ref);
    assert!(
        direct_card.status.success(),
        "direct card failed: {}",
        String::from_utf8_lossy(&direct_card.stderr)
    );
    let direct_doc: Value = serde_json::from_slice(&direct_card.stdout).unwrap();
    assert_eq!(direct_doc["data"]["full_name"], "orders");
    assert_eq!(direct_doc["data"]["short"], "订单");
    assert_eq!(direct_doc["data"]["role"], "订单核心");
    assert_eq!(direct_doc["data"]["doing"], "直接干活");

    // 5. SAME-PANE RESTART AFTER `--forget`: wipes stale doing, short, and role!
    let fg = sb.run_no_stdin(&["card", "--forget", "--json"], &e3_ref);
    assert!(fg.status.success());
    seed_host_state(
        &sb,
        use_herdr,
        if use_herdr {
            json!([make_herdr_agent(
                p3,
                Some("orders"),
                "claude",
                cwd,
                "sess-3-RESTARTED",
                json!({"name": "orders", "short": "订单", "role": "订单核心", "doing": "遗忘前遗留"})
            )])
        } else {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            json!([make_hc_terminal(
                p3,
                "claude",
                cwd,
                52103,
                1700002103,
                json!({"patmat.name": "orders", "patmat.short": "订单", "patmat.role": "订单核心", "patmat.doing": "遗忘前遗留", "patmat.doing_at": now_ms.to_string()})
            )])
        },
    );
    let who_after_fg = sb.run_no_stdin(&["who", "--json"], &e3_ref);
    assert!(who_after_fg.status.success());
    let arr_fg: Value = serde_json::from_slice(&who_after_fg.stdout).unwrap();
    let wiped = &arr_fg.as_array().unwrap()[0];
    assert!(wiped["tokens"].get("doing").is_none());
    assert!(wiped["tokens"].get("short").is_none());
    assert!(wiped["tokens"].get("role").is_none());
}

#[test]
fn collision_fallback_and_restart_herdr() {
    run_collision_fallback_and_restart_matrix(true);
}

#[test]
fn collision_fallback_and_restart_hc() {
    run_collision_fallback_and_restart_matrix(false);
}

fn run_same_pane_restart_leak_regression(use_herdr: bool) {
    let sb = Sandbox::new();
    if use_herdr {
        sb.install_mock_herdr();
    } else {
        sb.install_mock_hc();
    }

    let proj_a = sb.root_path.join("proj-a");
    let proj_b = sb.root_path.join("proj-b");
    let proj_c = sb.root_path.join("proj-c");
    let proj_d = sb.root_path.join("proj-d");
    let proj_e = sb.root_path.join("proj-e");
    for d in [&proj_a, &proj_b, &proj_c, &proj_d, &proj_e] {
        fs::create_dir_all(d).unwrap();
    }
    let cwd_a = proj_a.to_str().unwrap();
    let cwd_b = proj_b.to_str().unwrap();
    let cwd_c = proj_c.to_str().unwrap();
    let cwd_d = proj_d.to_str().unwrap();
    let cwd_e = proj_e.to_str().unwrap();

    let (pa, pb, pc, pd, pe) = if use_herdr {
        ("w1:p1", "w1:p2", "w1:p3", "w1:p4", "w1:p5")
    } else {
        ("t1", "t2", "t3", "t4", "t5")
    };
    let env_for = |pane: &str| -> Vec<(&'static str, String)> {
        if use_herdr {
            vec![
                ("HERDR_ENV", "1".into()),
                ("HERDR_PANE_ID", pane.to_string()),
            ]
        } else {
            vec![
                ("HERDR_ENV", "0".into()),
                ("HC_TERMINAL_ID", pane.to_string()),
            ]
        }
    };
    let ea = env_for(pa);
    let ea_ref: Vec<(&str, &str)> = ea.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let eb = env_for(pb);
    let eb_ref: Vec<(&str, &str)> = eb.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let ec = env_for(pc);
    let ec_ref: Vec<(&str, &str)> = ec.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let ed = env_for(pd);
    let ed_ref: Vec<(&str, &str)> = ed.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let ee = env_for(pe);
    let ee_ref: Vec<(&str, &str)> = ee.iter().map(|(k, v)| (*k, v.as_str())).collect();

    // Seed initial incarnations for A1..E1.
    seed_host_state(
        &sb,
        use_herdr,
        if use_herdr {
            json!([
                make_herdr_agent(pa, None, "claude", cwd_a, "sess-a-1", json!({})),
                make_herdr_agent(pb, None, "claude", cwd_b, "sess-b-1", json!({})),
                make_herdr_agent(pc, None, "claude", cwd_c, "sess-c-1", json!({})),
                make_herdr_agent(pd, None, "claude", cwd_d, "sess-d-1", json!({})),
                make_herdr_agent(pe, None, "claude", cwd_e, "sess-e-1", json!({}))
            ])
        } else {
            json!([
                make_hc_terminal(pa, "claude", cwd_a, 53001, 1700003001, json!({})),
                make_hc_terminal(pb, "claude", cwd_b, 53002, 1700003002, json!({})),
                make_hc_terminal(pc, "claude", cwd_c, 53003, 1700003003, json!({})),
                make_hc_terminal(pd, "claude", cwd_d, 53004, 1700003004, json!({})),
                make_hc_terminal(pe, "claude", cwd_e, 53005, 1700003005, json!({}))
            ])
        },
    );

    // Setup A1 (--remember), B1 (--remember), C1 (unremembered full card), D1 (unremembered name only), E1 (unremembered name + doing).
    assert!(
        sb.run_no_stdin(
            &[
                "card",
                "--full-name",
                "payments",
                "--name",
                "支付",
                "--role",
                "支付网关",
                "--doing",
                "旧任务A1",
                "--remember",
                "--json"
            ],
            &ea_ref,
        )
        .status
        .success()
    );
    assert!(
        sb.run_no_stdin(
            &[
                "card",
                "--full-name",
                "billing",
                "--name",
                "账单",
                "--role",
                "账单核心",
                "--doing",
                "旧任务B1",
                "--remember",
                "--json"
            ],
            &eb_ref,
        )
        .status
        .success()
    );
    assert!(
        sb.run_no_stdin(
            &[
                "card",
                "--full-name",
                "secret-oneoff",
                "--name",
                "临时",
                "--role",
                "临时职责",
                "--doing",
                "旧任务C1",
                "--json"
            ],
            &ec_ref,
        )
        .status
        .success()
    );
    assert!(
        sb.run_no_stdin(
            &["card", "--full-name", "only-name-oneoff", "--json"],
            &ed_ref,
        )
        .status
        .success()
    );
    assert!(
        sb.run_no_stdin(
            &[
                "card",
                "--full-name",
                "ephemeral-e1",
                "--doing",
                "旧任务E1",
                "--json"
            ],
            &ee_ref,
        )
        .status
        .success()
    );

    // Restart ALL five panes in place (new incarnations, while host retains all stale metadata!).
    let state_file = sb.mock_state.join(if use_herdr {
        "agents.json"
    } else {
        "terminals.json"
    });
    let mut host_doc: Value =
        serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
    if use_herdr {
        for (idx, a) in host_doc["result"]["agents"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .enumerate()
        {
            a["agent_session"]["value"] = json!(format!("sess-restarted-{idx}"));
        }
    } else {
        for (idx, t) in host_doc["result"]["terminals"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .enumerate()
        {
            t["pid"] = json!(54000 + idx as u32);
            t["created_ms"] = json!(1700004000i64 + idx as i64);
        }
    }
    fs::write(&state_file, host_doc.to_string()).unwrap();

    // Finding 1: A2 (same-pane restart) runs `card --full-name temp-a2` -> MUST clear stale short/role/doing!
    let a2_out = sb.run_no_stdin(&["card", "--full-name", "temp-a2", "--json"], &ea_ref);
    assert!(
        a2_out.status.success(),
        "A2 card failed: stdout={} stderr={}",
        String::from_utf8_lossy(&a2_out.stdout),
        String::from_utf8_lossy(&a2_out.stderr)
    );
    let a2_doc: Value = serde_json::from_slice(&a2_out.stdout).unwrap();
    assert_eq!(a2_doc["data"]["full_name"], "temp-a2");
    assert!(
        a2_doc["data"]["short"].is_null(),
        "A2 explicit rename after restart MUST clear stale short: {a2_doc}"
    );
    assert!(
        a2_doc["data"]["role"].is_null(),
        "A2 explicit rename after restart MUST clear stale role: {a2_doc}"
    );
    assert!(
        a2_doc["data"]["doing"].is_null(),
        "A2 explicit rename after restart MUST clear stale doing: {a2_doc}"
    );

    // Finding 2: B2 (same-pane restart) runs direct `card --forget` -> MUST wipe stale billing/short/role/doing AND delete long_term_cards!
    let b2_out = sb.run_no_stdin(&["card", "--forget", "--json"], &eb_ref);
    assert!(
        b2_out.status.success(),
        "B2 forget failed: stdout={} stderr={}",
        String::from_utf8_lossy(&b2_out.stdout),
        String::from_utf8_lossy(&b2_out.stderr)
    );
    let b2_doc: Value = serde_json::from_slice(&b2_out.stdout).unwrap();
    assert_eq!(b2_doc["data"]["long_term_card"]["action"], "forgotten");
    assert_eq!(
        b2_doc["data"]["full_name"], "proj-b",
        "B2 direct forget after restart MUST reset stale name to default: {b2_doc}"
    );
    assert!(b2_doc["data"]["short"].is_null());
    assert!(b2_doc["data"]["role"].is_null());
    assert!(b2_doc["data"]["doing"].is_null());

    // Finding 3 (card path): E2 (same-pane restart, unremembered) runs `card --doing 新任务E2` -> MUST reset stale `ephemeral-e1` to `proj-e`!
    let e2_out = sb.run_no_stdin(&["card", "--doing", "新任务E2", "--json"], &ee_ref);
    assert!(e2_out.status.success());
    let e2_doc: Value = serde_json::from_slice(&e2_out.stdout).unwrap();
    assert_eq!(
        e2_doc["data"]["full_name"], "proj-e",
        "E2 direct card after unremembered restart MUST reset old custom name to default: {e2_doc}"
    );
    assert_eq!(e2_doc["data"]["doing"], "新任务E2");

    // Finding 3 (who path) + Finding 2 post-check: `who --json` MUST reset C2 -> `proj-c` (clearing short/role/doing),
    // D2 -> `proj-d` (even when D1 only had a custom full_name!), and confirm B2 stays clean!
    let who_out = sb.run_no_stdin(&["who", "--json"], &ea_ref);
    assert!(who_out.status.success());
    let arr: Value = serde_json::from_slice(&who_out.stdout).unwrap();
    let find_pane = |pane: &str| {
        arr.as_array()
            .unwrap()
            .iter()
            .find(|a| a["pane_id"] == pane)
            .unwrap()
            .clone()
    };

    let b2_live = find_pane(pb);
    assert_eq!(b2_live["name"], "proj-b");
    assert!(b2_live["tokens"].get("short").is_none());
    assert!(b2_live["tokens"].get("role").is_none());
    assert!(b2_live["tokens"].get("doing").is_none());

    let c2_live = find_pane(pc);
    assert_eq!(
        c2_live["name"], "proj-c",
        "C2 after unremembered restart MUST reset secret-oneoff to default proj-c: {c2_live}"
    );
    assert!(c2_live["tokens"].get("short").is_none());
    assert!(c2_live["tokens"].get("role").is_none());
    assert!(c2_live["tokens"].get("doing").is_none());

    let d2_live = find_pane(pd);
    assert_eq!(
        d2_live["name"], "proj-d",
        "D2 after unremembered name-only restart MUST reset only-name-oneoff to default proj-d: {d2_live}"
    );
    assert!(d2_live["tokens"].get("short").is_none());
    assert!(d2_live["tokens"].get("role").is_none());
    assert!(d2_live["tokens"].get("doing").is_none());

    // Confirm SQLite: A1's long-term card (`payments`) stayed intact (was NOT overwritten by A2),
    // while B1's long-term card (`billing`) was deleted!
    sb.stop_daemon();
    let store = Store::open(&sb.state_dir, 9_999_999).unwrap();
    let key_a = LongTermCardKey::resolve_from_cwd(cwd_a, "claude").unwrap();
    let key_b = LongTermCardKey::resolve_from_cwd(cwd_b, "claude").unwrap();
    assert_eq!(
        store.get_long_term_card(&key_a).unwrap().unwrap().full_name,
        "payments"
    );
    assert!(store.get_long_term_card(&key_b).unwrap().is_none());
}

#[test]
fn same_pane_restart_explicit_full_name_forget_and_unremembered_name_reset_herdr() {
    run_same_pane_restart_leak_regression(true);
}

#[test]
fn same_pane_restart_explicit_full_name_forget_and_unremembered_name_reset_hc() {
    run_same_pane_restart_leak_regression(false);
}

#[test]
fn sub_agent_hard_isolation_blocks_remember_forget_and_never_restores() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    let repo = sb.root_path.join("billing");
    fs::create_dir_all(&repo).unwrap();
    let cwd = repo.to_str().unwrap();

    seed_host_state(
        &sb,
        true,
        json!([make_herdr_agent(
            "w1:p1",
            Some("lead"),
            "claude",
            cwd,
            "sess-lead-1",
            json!({"name": "lead"})
        )]),
    );
    let parent_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    // 1. Main Agent saves long-term card for (billing, billing, claude).
    let rem = sb.run_no_stdin(
        &[
            "card",
            "--full-name",
            "billing-main",
            "--name",
            "主账单",
            "--role",
            "账单负责",
            "--remember",
            "--json",
        ],
        &parent_env,
    );
    assert!(rem.status.success());

    // 2. Main Agent spawns a sub-agent of the SAME CLI (`claude`) in the EXACT SAME directory!
    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--cwd",
            cwd,
            "--full-name",
            "sub-worker",
            "--name",
            "子工",
            "--role",
            "子任务",
            "--json",
        ],
        &parent_env,
    );
    assert!(
        sp.status.success(),
        "spawn failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp.stdout),
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let child_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", child_pane.as_str())];

    // 3. Sub-agent MUST be blocked (exit 9 `not_authorized`) on CLI & MCP `--remember` and `--forget`.
    let sub_rem = sb.run_no_stdin(&["card", "--remember", "--json"], &child_env);
    assert_eq!(
        sub_rem.status.code(),
        Some(9),
        "sub-agent --remember must exit 9: {}",
        String::from_utf8_lossy(&sub_rem.stdout)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&sub_rem.stdout).unwrap()["error"]["code"],
        "not_authorized"
    );

    let sub_fg = sb.run_no_stdin(&["card", "--forget", "--json"], &child_env);
    assert_eq!(sub_fg.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&sub_fg.stdout).unwrap()["error"]["code"],
        "not_authorized"
    );

    let sub_mcp_rem = sb.mcp_call(&child_env, "card", json!({"remember": true}));
    assert_eq!(sub_mcp_rem["result"]["isError"], true);
    assert_eq!(
        sub_mcp_rem["result"]["structuredContent"]["error"]["code"],
        "not_authorized"
    );

    let sub_mcp_fg = sb.mcp_call(&child_env, "card", json!({"forget": true}));
    assert_eq!(sub_mcp_fg["result"]["isError"], true);
    assert_eq!(
        sub_mcp_fg["result"]["structuredContent"]["error"]["code"],
        "not_authorized"
    );

    // 4. Ordinary `card` STILL works for the sub-agent (only updates its own live card).
    let sub_ord = sb.run_no_stdin(&["card", "--doing", "运行单测", "--json"], &child_env);
    assert!(sub_ord.status.success());
    let sub_ord_doc: Value = serde_json::from_slice(&sub_ord.stdout).unwrap();
    assert_eq!(sub_ord_doc["data"]["full_name"], "sub-worker");
    assert_eq!(sub_ord_doc["data"]["doing"], "运行单测");

    // 5. Even if parent exits (making `billing-main` free!) and child's card tokens are blanked
    //    (keeping its exact spawned incarnation!), `who` MUST NEVER restore Main Agent's
    //    long-term card onto the sub-agent!
    let agents_raw: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    let mut child_entry = agents_raw["result"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == child_pane)
        .unwrap()
        .clone();
    child_entry["name"] = Value::Null;
    child_entry["tokens"] = json!({});
    seed_host_state(&sb, true, json!([child_entry]));
    let who_sub = sb.run_no_stdin(&["who", "--json"], &child_env);
    assert!(who_sub.status.success());
    let who_sub_arr: Value = serde_json::from_slice(&who_sub.stdout).unwrap();
    assert_ne!(
        who_sub_arr[0]["name"].as_str(),
        Some("billing-main"),
        "sub-agent MUST NEVER restore Main Agent long-term card: {who_sub_arr}"
    );
    assert!(who_sub_arr[0]["tokens"].get("role").is_none());

    // Verify Main Agent's long-term card is still untouched in SQLite.
    sb.stop_daemon();
    let store = Store::open(&sb.state_dir, 9_999_999).unwrap();
    let key = LongTermCardKey::resolve_from_cwd(cwd, "claude").unwrap();
    let rec = store.get_long_term_card(&key).unwrap().unwrap();
    assert_eq!(rec.full_name, "billing-main");
    assert_eq!(rec.short.as_deref(), Some("主账单"));
}

#[test]
fn same_instance_rename_preserves_open_asks_and_subagents_while_replacement_isolates() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    let repo = sb.root_path.join("core");
    fs::create_dir_all(&repo).unwrap();
    let cwd = repo.to_str().unwrap();

    seed_host_state(
        &sb,
        true,
        json!([
            make_herdr_agent(
                "w1:p1",
                Some("lead"),
                "claude",
                cwd,
                "sess-lead-1",
                json!({"name": "lead", "short": "主控", "role": "协调"})
            ),
            make_herdr_agent(
                "w1:p2",
                Some("db"),
                "codex",
                cwd,
                "sess-db-1",
                json!({"name": "db", "short": "库", "role": "数据库"})
            )
        ]),
    );
    let lead_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    // 1. Parent spawns a child, asks both peer `db` and child `worker`.
    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--cwd",
            cwd,
            "--full-name",
            "worker",
            "--name",
            "执行",
            "--role",
            "子任务",
            "--json",
        ],
        &lead_env,
    );
    assert!(sp.status.success());
    let child_pane = serde_json::from_slice::<Value>(&sp.stdout).unwrap()["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", child_pane.as_str())];

    let ask_peer = sb.run_with_stdin(
        &["ask", "db", "-s", "check schema", "--json"],
        &lead_env,
        "Please check index.\n",
    );
    assert!(ask_peer.status.success());
    let ask_peer_id = serde_json::from_slice::<Value>(&ask_peer.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_child = sb.run_with_stdin(
        &["ask", "worker", "-s", "run check", "--json"],
        &lead_env,
        "Please run unit check.\n",
    );
    assert!(ask_child.status.success());
    let ask_child_id = serde_json::from_slice::<Value>(&ask_child.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let lead_me_before: Value =
        serde_json::from_slice(&sb.run_no_stdin(&["me", "--json"], &lead_env).stdout).unwrap();
    let lead_inst_before = lead_me_before["data"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Rename parent (`lead` -> `lead-v2`), child (`worker` -> `worker-v2`), and peer (`db` -> `db-v2`).
    let ren_lead = sb.run_no_stdin(
        &[
            "card",
            "--full-name",
            "lead-v2",
            "--name",
            "新主控",
            "--json",
        ],
        &lead_env,
    );
    assert!(ren_lead.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&ren_lead.stdout).unwrap()["data"]["instance_id"],
        lead_inst_before
    );
    assert!(
        sb.run_no_stdin(&["card", "--full-name", "worker-v2", "--json"], &child_env)
            .status
            .success()
    );
    assert!(
        sb.run_no_stdin(&["card", "--full-name", "db-v2", "--json"], &db_env)
            .status
            .success()
    );

    // 2b. Attempting duplicate rename (`db-v2` -> `lead-v2`) fails atomically with `operation_conflict` (exit 11).
    let dup = sb.run_no_stdin(&["card", "--full-name", "lead-v2", "--json"], &db_env);
    assert_eq!(dup.status.code(), Some(11));
    assert_eq!(
        serde_json::from_slice::<Value>(&dup.stdout).unwrap()["error"]["code"],
        "operation_conflict"
    );

    // 3. Original replies from BOTH renamed peer and renamed child remain reachable and deliver to renamed parent!
    let rep_peer = sb.run_with_stdin(&["reply", &ask_peer_id, "--json"], &db_env, "Index ok.\n");
    assert!(
        rep_peer.status.success(),
        "renamed peer reply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_peer.stdout),
        String::from_utf8_lossy(&rep_peer.stderr)
    );
    let rep_peer_doc: Value = serde_json::from_slice(&rep_peer.stdout).unwrap();
    assert_eq!(rep_peer_doc["data"]["answer"], "answered");
    assert_eq!(rep_peer_doc["data"]["notification"], "delivered");

    let rep_child = sb.run_with_stdin(
        &["reply", &ask_child_id, "--json"],
        &child_env,
        "Unit check passed.\n",
    );
    assert!(rep_child.status.success());
    let rep_child_doc: Value = serde_json::from_slice(&rep_child.stdout).unwrap();
    assert_eq!(rep_child_doc["data"]["answer"], "answered");
    assert_eq!(rep_child_doc["data"]["notification"], "delivered");

    // 4. Child `me` reflects renamed parent address; parent `me`, `who --mine`, and `dismiss` still own renamed child!
    let child_me: Value =
        serde_json::from_slice(&sb.run_no_stdin(&["me", "--json"], &child_env).stdout).unwrap();
    assert_eq!(child_me["data"]["parent"]["address"], "lead-v2@w1:p1");

    let lead_mine: Value = serde_json::from_slice(
        &sb.run_no_stdin(&["who", "--mine", "--json"], &lead_env)
            .stdout,
    )
    .unwrap();
    assert_eq!(lead_mine["data"]["matches"].as_array().unwrap().len(), 1);
    assert_eq!(lead_mine["data"]["matches"][0]["full_name"], "worker-v2");

    let dismiss_ok = sb.run_no_stdin(&["dismiss", "worker-v2", "--json"], &lead_env);
    assert!(
        dismiss_ok.status.success(),
        "renamed parent must still dismiss renamed child: {}",
        String::from_utf8_lossy(&dismiss_ok.stdout)
    );

    // 5. Same-name replacement / restart isolation: spawn a new child + open ask, then replace
    //    incarnations on `w1:p1` and `w1:p2` keeping identical names `lead-v2` and `db-v2`.
    let sp2 = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--cwd",
            cwd,
            "--full-name",
            "worker-keep",
            "--role",
            "保留",
            "--json",
        ],
        &lead_env,
    );
    assert!(sp2.status.success());
    let keep_pane = serde_json::from_slice::<Value>(&sp2.stdout).unwrap()["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_open = sb.run_with_stdin(
        &["ask", "db-v2", "-s", "before restart", "--json"],
        &lead_env,
        "Open ask before restart.\n",
    );
    assert!(ask_open.status.success());
    let ask_open_id = serde_json::from_slice::<Value>(&ask_open.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Replace `w1:p1` and `w1:p2` incarnations while keeping the same names & keeping `worker-keep` intact.
    let mut current_agents: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in current_agents["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == "w1:p1" {
            a["agent_session"]["value"] = json!("sess-lead-REPLACED");
        } else if a["pane_id"] == "w1:p2" {
            a["agent_session"]["value"] = json!("sess-db-REPLACED");
        }
    }
    fs::write(
        sb.mock_state.join("agents.json"),
        current_agents.to_string(),
    )
    .unwrap();

    // Replaced `db-v2` on the same pane CANNOT reply to old ask (`stale_instance`, exit 9).
    let bad_reply = sb.run_with_stdin(&["reply", &ask_open_id, "--json"], &db_env, "hijack\n");
    assert_eq!(bad_reply.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_reply.stdout).unwrap()["error"]["code"],
        "stale_instance"
    );

    // Replaced `lead-v2` CANNOT dismiss old parent's child (`not_parent`, exit 9) and CANNOT read old ask (`not_authorized`, exit 9).
    let bad_dismiss = sb.run_no_stdin(&["dismiss", "worker-keep", "--json"], &lead_env);
    assert_eq!(bad_dismiss.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_dismiss.stdout).unwrap()["error"]["code"],
        "not_parent"
    );
    let bad_result = sb.run_no_stdin(&["result", &ask_open_id, "--json"], &lead_env);
    assert_eq!(bad_result.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_result.stdout).unwrap()["error"]["code"],
        "not_authorized"
    );
    // Keep child still alive!
    let live_now: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    assert!(
        live_now["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["pane_id"] == keep_pane)
    );
}

#[test]
fn legacy_daemon_without_long_term_cards_capability_fails_closed() {
    let sb = Sandbox::new();
    let listener = UnixListener::bind(&sb.socket_path).unwrap();
    let card_rpcs = Arc::new(AtomicUsize::new(0));
    let card_rpcs_srv = Arc::clone(&card_rpcs);

    let srv = thread::spawn(move || {
        // Serve 5 connections:
        // 1: CLI `card --remember` (must abort after hello!)
        // 2: CLI `card --forget` (must abort after hello!)
        // 3: MCP `card {remember: true}` (must abort after hello!)
        // 4: MCP `card {forget: true}` (must abort after hello!)
        // 5: CLI ordinary `card --role api` (MUST reach `card` RPC without `remember`/`forget` fields!)
        for _ in 0..5 {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut r = BufReader::new(stream.try_clone().unwrap());
            let mut w = BufWriter::new(stream);
            let Some(frame) = read_frame(&mut r, MAX_FRAME_BYTES).unwrap() else {
                continue;
            };
            let req: Value = serde_json::from_slice(&frame).unwrap();
            assert_eq!(req["method"], "hello");
            // Legacy daemon advertises NO `card.long_term.v1` capability.
            let hello = json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "proto": 1,
                    "daemon_version": "0.1.0",
                    "schema_version": 1,
                    "daemon_id": "d_legacy_p1",
                    "pid": 4242,
                    "max_frame_bytes": 1048576
                }
            });
            write_frame(&mut w, &serde_json::to_vec(&hello).unwrap()).unwrap();

            if let Ok(Some(next_frame)) = read_frame(&mut r, MAX_FRAME_BYTES) {
                let next_req: Value = serde_json::from_slice(&next_frame).unwrap();
                if next_req["method"] == "card" {
                    card_rpcs_srv.fetch_add(1, Ordering::SeqCst);
                    // Verify Phase 1 wire compatibility: ordinary card omits `remember` and `forget`!
                    assert!(
                        next_req["params"]["args"].get("remember").is_none()
                            && next_req["params"]["args"].get("forget").is_none(),
                        "ordinary card MUST omit remember/forget on wire for legacy daemon: {next_req}"
                    );
                    let ok_resp = json!({
                        "jsonrpc": "2.0",
                        "id": next_req["id"],
                        "result": {
                            "operation_id": next_req["params"]["operation_id"],
                            "instance_id": "inst_legacy",
                            "pane_id": "w1:p1",
                            "full_name": "web",
                            "short": null,
                            "role": "api",
                            "doing": null,
                            "agent": {"pane_id": "w1:p1", "name": "web", "tokens": {"role": "api"}},
                            "session": {"host": "herdr", "name": "default", "endpoint": "/tmp/h.sock"}
                        }
                    });
                    write_frame(&mut w, &serde_json::to_vec(&ok_resp).unwrap()).unwrap();
                }
            }
        }
    });

    let env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    let cli_rem = sb.run_no_stdin(&["card", "--remember", "--json"], &env);
    assert_eq!(cli_rem.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&cli_rem.stdout).unwrap()["error"]["code"],
        "daemon_capability_unsupported"
    );

    let cli_fg = sb.run_no_stdin(&["card", "--forget", "--json"], &env);
    assert_eq!(cli_fg.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&cli_fg.stdout).unwrap()["error"]["code"],
        "daemon_capability_unsupported"
    );

    let mcp_rem = sb.mcp_call(&env, "card", json!({"remember": true}));
    assert_eq!(mcp_rem["result"]["isError"], true);
    assert_eq!(
        mcp_rem["result"]["structuredContent"]["error"]["code"],
        "daemon_capability_unsupported"
    );

    let mcp_fg = sb.mcp_call(&env, "card", json!({"forget": true}));
    assert_eq!(mcp_fg["result"]["isError"], true);
    assert_eq!(
        mcp_fg["result"]["structuredContent"]["error"]["code"],
        "daemon_capability_unsupported"
    );
    assert_eq!(
        card_rpcs.load(Ordering::SeqCst),
        0,
        "legacy daemon MUST NOT receive card RPC when capability check fails"
    );

    // Ordinary `card --role api` STILL works against legacy Phase 1 daemon!
    let ord = sb.run_no_stdin(&["card", "--role", "api", "--json"], &env);
    assert!(
        ord.status.success(),
        "ordinary card must remain compatible with legacy daemon: {}",
        String::from_utf8_lossy(&ord.stderr)
    );
    assert_eq!(card_rpcs.load(Ordering::SeqCst), 1);

    srv.join().unwrap();
}
