//! End-to-end Rust daemon integration tests for Issue #23 (Agent launch presets & unified
//! `~/.config/patmat/config.toml` infrastructure):
//! - Isolated `PATMAT_CONFIG_DIR` / `PATMAT_TEST_MODE=1` separation from `~/.local/state/patmat`
//! - `patmat presets [--scope main|sub|all] [--validate] [--json]` & MCP `list_presets`
//! - Conservative built-in baselines (`main` empty args, read-only `review`, default-approval `implement`)
//! - Explicit `allowed`, `installed`, `verified` reporting
//! - Validation of duplicate presets, bad types, safety baseline conflicts, `dsh` exit 12,
//!   and reserved `[naming]`/`[card]`/`[concurrency]`/`[retention]` sections (preserving original file)
//! - `spawn --preset <name>` with `<kind>`, `--cwd`, `--name`, `--role`, `-- <extra>` overrides,
//!   unified Codex `--no-daemon` on `hc`, and Phase 1 `agy` safety precheck (never bypassed)
//! - Fail-closed `DaemonClient::require_capability("presets.v1")` against legacy Phase 1 daemons

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use patmat_core::identity::HostKind;
use patmat_proto::{
    MAX_FRAME_BYTES, PROTO_VERSION, RpcResponse, SpawnReadiness, SpawnResult, parse_request,
    read_frame, write_frame,
};
use serde_json::{Value, json};
use tempfile::TempDir;

struct PresetSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    config_dir: PathBuf,
    socket_path: PathBuf,
}

impl PresetSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm23-")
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
        for d in [&bin_dir, &home_dir, &mock_state, &state_dir, &config_dir] {
            fs::create_dir_all(d).unwrap();
        }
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

    fn config_path(&self) -> PathBuf {
        self.config_dir.join("config.toml")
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

    fn make_dummy_cli(&self, name: &str) {
        let p = self.bin_dir.join(name);
        fs::write(&p, "#!/usr/bin/env bash\nexit 0\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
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

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"
case "${1:-}" in
  agent)
    sub=${2:-}; shift 2
    case "$sub" in
      list) cat "$state/agents.json" ;;
      get)
        target=$1
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$state/agents.json")
        if [ -z "$out" ]; then
          printf '{"error":{"code":"not_found","message":"no agent %s"}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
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
        tmp=$(mktemp)
        jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" \
          '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, state_change_seq:1, agent_session:{value:("sess-"+$p), source:"herdr:agent_session"}, tokens:{}}]' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  pane)
    sub=${2:-}; shift 2
    case "$sub" in
      get) printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"ws1"}}}\n' "$1" ;;
      report-metadata) printf '{"result":{"ok":true}}\n' ;;
      close) printf '{"result":{"ok":true}}\n' ;;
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
      rename|close) printf '{"result":{"ok":true}}\n' ;;
    esac
    ;;
esac
"#;
        let p = self.bin_dir.join("herdr");
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            self.mock_state.join("agents.json"),
            json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p1",
                            "name": "alice",
                            "agent": "codex",
                            "agent_status": "working",
                            "cwd": "/tmp",
                            "tab_id": "t1",
                            "state_change_seq": 1,
                            "agent_session": { "value": "sess-alice-1", "source": "herdr:agent_session" },
                            "tokens": { "name": "alice", "short": "甲" }
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();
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
  run)
    shift
    name="" cwd=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --name) name=$2; shift 2 ;;
        --cwd) cwd=$2; shift 2 ;;
        --label) shift 2 ;;
        --) shift; break ;;
        *) shift ;;
      esac
    done
    kind=${1:-}
    seq=$(cat "$state/hc_seq" 2>/dev/null || echo 0)
    seq=$((seq + 1))
    printf '%s\n' "$seq" >"$state/hc_seq"
    addr="t$((80 + seq))"
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg c "$cwd" --arg k "$kind" \
      --arg parent "${HC_TERMINAL_ID:-}" --argjson pid "$((6000 + seq))" --argjson cms "$((1700000000000 + seq))" \
      '.result.terminals += [{address:$a, name:$n, state:"live", reported:true, turn:1, pid:$pid, created_ms:$cms, parent:$parent, cwd:$c, foreground:{name:$k, cwd:$c}, status:{app:$k, state:"idle"}, labels:{}}]' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"address":"%s"}\n' "$addr"
    ;;
  wait) printf '{"ok":true}\n' ;;
  kill|rm) printf '{"ok":true}\n' ;;
esac
"#;
        let p = self.bin_dir.join("hc");
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            self.mock_state.join("terminals.json"),
            json!({
                "result": {
                    "terminals": [
                        {
                            "address": "t1",
                            "name": "app",
                            "state": "live",
                            "reported": true,
                            "turn": 1,
                            "pid": 2001,
                            "created_ms": 1700000010001_i64,
                            "cwd": "/tmp",
                            "foreground": { "name": "codex", "cwd": "/tmp" },
                            "status": { "app": "codex", "state": "working" },
                            "labels": { "patmat.name": "app", "patmat.short": "主控" }
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();
    }

    fn stop_daemon(&self) {
        if self.socket_path.exists() {
            let _ = self.cmd(&["daemon", "stop"]).output();
        }
    }
}

impl Drop for PresetSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

#[test]
fn presets_cli_and_mcp_scopes_defaults_allowed_installed_verified() {
    let sb = PresetSandbox::new();
    sb.make_dummy_cli("codex");
    sb.make_dummy_cli("claude");
    sb.make_dummy_cli("dsh");

    // 1. Plain terminal (outside host): `patmat presets --json` succeeds, never creates config.toml.
    let out = sb.cmd(&["presets", "--json"]).output().unwrap();
    assert!(
        out.status.success(),
        "presets --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !sb.config_path().exists(),
        "patmat presets must never create config.toml when absent"
    );

    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], true);
    let data = &doc["data"];
    assert_eq!(data["valid"], true);
    assert_eq!(data["config_exists"], false);
    assert_eq!(
        data["config_path"].as_str().unwrap(),
        sb.config_path().to_string_lossy()
    );

    let presets = data["presets"].as_array().unwrap();
    let names: Vec<&str> = presets
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["main", "review", "implement"]);

    // `main` has empty args; `review` is read-only; `implement` is default_approval.
    let main = &presets[0];
    assert_eq!(main["scope"], "main");
    assert_eq!(main["expanded_args"], json!([]));
    assert_eq!(main["allowed"], true);

    let review = &presets[1];
    assert_eq!(review["scope"], "sub");
    assert_eq!(review["permission"], "read_only");
    assert_eq!(review["allowed"], true);
    assert_eq!(review["installed"], true);
    assert_eq!(review["verified"], true);
    assert_eq!(
        review["host_args"]["herdr"],
        json!(["-c", "check_for_update_on_startup=false", "-s", "read-only"])
    );
    assert_eq!(
        review["host_args"]["hc"],
        json!([
            "--no-daemon",
            "-c",
            "check_for_update_on_startup=false",
            "-s",
            "read-only"
        ])
    );

    let clients = data["clients"].as_array().unwrap();
    let find_client = |k: &str| clients.iter().find(|c| c["kind"] == k).unwrap();
    assert_eq!(find_client("codex")["allowed"], true);
    assert_eq!(find_client("codex")["installed"], true);
    assert_eq!(find_client("codex")["verified"], true);
    assert_eq!(find_client("claude")["allowed"], true);
    assert_eq!(find_client("claude")["installed"], true);
    assert_eq!(find_client("claude")["verified"], false);
    assert_eq!(find_client("kimi")["allowed"], true);
    assert_eq!(find_client("kimi")["installed"], false);
    assert_eq!(find_client("kimi")["verified"], false);
    assert_eq!(find_client("dsh")["allowed"], true);
    assert_eq!(find_client("dsh")["installed"], true);
    assert_eq!(find_client("dsh")["verified"], false);

    // 2. Scope filters (`--scope main` vs `--scope sub`)
    let main_only = sb
        .cmd(&["presets", "--scope", "main", "--json"])
        .output()
        .unwrap();
    assert!(main_only.status.success());
    let main_doc: Value = serde_json::from_slice(&main_only.stdout).unwrap();
    let main_names: Vec<&str> = main_doc["data"]["presets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(main_names, vec!["main"]);

    let sub_only = sb
        .cmd(&["presets", "--scope=sub", "--validate", "--json"])
        .output()
        .unwrap();
    assert!(sub_only.status.success());
    let sub_doc: Value = serde_json::from_slice(&sub_only.stdout).unwrap();
    let sub_names: Vec<&str> = sub_doc["data"]["presets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(sub_names, vec!["review", "implement"]);

    // 3. MCP `list_presets` inside `hc` detects `active_host = "hc"` and returns `--no-daemon`.
    let mcp_out = sb.run_with_stdin(
        &["mcp"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
        concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_presets","arguments":{"scope":"sub","validate":true}}}"#,
            "\n"
        ),
    );
    assert!(mcp_out.status.success());
    let lines: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["result"]["tools"].as_array().unwrap().len(), 16);
    assert_eq!(lines[1]["result"]["isError"], false);
    assert_eq!(lines[1]["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        lines[1]["result"]["structuredContent"]["data"]["active_host"],
        "hc"
    );
    let mcp_rev = lines[1]["result"]["structuredContent"]["data"]["presets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "review")
        .unwrap();
    assert_eq!(
        mcp_rev["expanded_args"],
        json!([
            "--no-daemon",
            "-c",
            "check_for_update_on_startup=false",
            "-s",
            "read-only"
        ])
    );
}

#[test]
fn config_validation_rejects_duplicates_bad_types_safety_conflicts_and_preserves_file() {
    let sb = PresetSandbox::new();
    let cfg_path = sb.config_path();

    // Case 1: Duplicate preset header -> exit 2, original file untouched.
    let dup_raw = "[presets.fast]\nkind = \"codex\"\n\n[presets.fast]\nkind = \"claude\"\n";
    fs::write(&cfg_path, dup_raw).unwrap();
    let out = sb
        .cmd(&["presets", "--validate", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["error"]["code"], "invalid_argument");
    assert_eq!(doc["error"]["recovery"], "needs_user");
    assert_eq!(doc["error"]["retry_safe"], false);
    assert_eq!(doc["data"]["issues"][0]["kind"], "duplicate_preset");
    assert_eq!(
        fs::read_to_string(&cfg_path).unwrap(),
        dup_raw,
        "broken config.toml must be preserved byte-for-byte"
    );

    // Case 2: Invalid arg type (`args` string instead of array) -> exit 2, file preserved.
    let bad_type = "[presets.fast]\nkind = \"codex\"\nargs = \"--model o3\"\n";
    fs::write(&cfg_path, bad_type).unwrap();
    let out = sb
        .cmd(&["presets", "--validate", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["data"]["issues"][0]["kind"], "invalid_type");
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), bad_type);

    // Case 3: Safety baseline conflict on `review` -> exit 2, file preserved.
    let bad_safety = "[presets.review]\npermission = \"default_approval\"\n";
    fs::write(&cfg_path, bad_safety).unwrap();
    let out = sb
        .cmd(&["presets", "--validate", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["data"]["issues"][0]["kind"], "safety_baseline_conflict");
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), bad_safety);

    // Case 4: `dsh` in preset validates cleanly after Issue #45 (ACP execution), while unknown
    //         shell kinds still fail closed with exit 2 and preserve the config file untouched.
    let dsh_cfg = "[presets.acp-dsh]\nkind = \"dsh\"\n";
    fs::write(&cfg_path, dsh_cfg).unwrap();
    let out = sb
        .cmd(&["presets", "--validate", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["data"]["valid"], true);
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), dsh_cfg);

    let bad_kind_cfg = "[presets.blocked-sh]\nkind = \"bash\"\n";
    fs::write(&cfg_path, bad_kind_cfg).unwrap();
    let out = sb
        .cmd(&["presets", "--validate", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), bad_kind_cfg);

    // Case 5: Valid config with all Phase 2 reserved sections (`[naming]`, `[card]`, `[concurrency]`, `[retention]`).
    let reserved_ok = r#"
schema_version = 1

[naming]
default_full_name = "project-cli"

[card]
require_on_collaborate = "strict"

[concurrency]
max_per_parent = 4
max_global = 10

[retention]
notice_days = 7
answered_ask_days = 30
open_ask_days = 90

[main]
args = []

[presets.review]
model = "gpt-5.4-mini"
reasoning_effort = "high"
"#;
    fs::write(&cfg_path, reserved_ok).unwrap();
    let out = sb
        .cmd(&["presets", "--validate", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "reserved Phase 2 sections must validate cleanly: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["valid"], true);
}

#[test]
fn spawn_preset_overrides_codex_hc_no_daemon_and_safety_conflict_rejection() {
    let sb = PresetSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();

    fs::write(
        sb.config_path(),
        r#"
[presets.review]
kind = "codex"
model = "gpt-5.4-mini"
reasoning_effort = "high"
role = "代码评审"
name = "评审"

[presets.custom-claude]
kind = "claude"
permission = "read_only"
args = ["--bare"]
"#,
    )
    .unwrap();

    // 1. `spawn --preset review` on herdr with temporary model override `-- -m o3`:
    //    replaces preset model without duplicating `-m`, preserves `-s read-only` & preset role/name.
    let work = sb._root.path().join("repo");
    fs::create_dir_all(&work).unwrap();
    let out = sb
        .cmd(&[
            "spawn",
            "--preset",
            "review",
            "--cwd",
            work.to_str().unwrap(),
            "--json",
            "--",
            "-m",
            "o3",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "spawn --preset review failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["preset"], "review");
    assert_eq!(doc["data"]["kind"], "codex");
    assert_eq!(doc["data"]["display_name"], "评审");
    let eff_review: Vec<&str> = doc["data"]["effective_args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        &eff_review[..8],
        &[
            "-c",
            "check_for_update_on_startup=false",
            "-s",
            "read-only",
            "-c",
            "model_reasoning_effort=\"high\"",
            "-m",
            "o3"
        ]
    );
    assert_eq!(eff_review.len(), 10);
    assert_eq!(eff_review[8], "-c");
    assert!(eff_review[9].starts_with("developer_instructions=\""));
    let hlog = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
    assert!(hlog.contains(
        "agent start alice-codex --kind codex --pane w1:p51 -- -c check_for_update_on_startup=false -s read-only -c model_reasoning_effort=\"high\" -m o3"
    ));
    assert!(hlog.contains("--token short=评审"));
    assert!(hlog.contains("--token role=代码评审"));

    // 2. Explicit `<kind>`, `--name`, `--role` override preset defaults cleanly.
    let out = sb
        .cmd(&[
            "spawn",
            "claude",
            "--preset",
            "review",
            "--name",
            "安全审",
            "--role",
            "安全审计",
            "--cwd",
            work.to_str().unwrap(),
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(out.status.success());
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["data"]["kind"], "claude");
    assert_eq!(doc["data"]["display_name"], "安全审");
    let eff_claude: Vec<&str> = doc["data"]["effective_args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        &eff_claude[..6],
        &[
            "--permission-mode",
            "plan",
            "--model",
            "gpt-5.4-mini",
            "--effort",
            "high"
        ]
    );
    assert_eq!(eff_claude.len(), 8);
    assert_eq!(eff_claude[6], "--append-system-prompt");
    assert!(eff_claude[7].contains("role: 安全审计"));

    // 3. Safety baseline conflicts on `--` override MUST fail BEFORE any host call.
    fs::write(sb.mock_state.join("herdr.log"), "").unwrap();
    for bad_flag in [
        vec!["-s", "workspace-write"],
        vec!["--dangerously-skip-permissions"],
        vec!["--full-auto"],
        vec!["-y"],
        vec!["/boost"],
        vec!["/swarm"],
    ] {
        let mut argv = vec!["spawn", "--preset", "review", "--json", "--"];
        argv.extend(bad_flag.iter().copied());
        let bad = sb
            .cmd(&argv)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .output()
            .unwrap();
        assert_eq!(
            bad.status.code(),
            Some(2),
            "override {bad_flag:?} must fail with exit 2"
        );
    }
    // 4. `main` scope preset and unsupported shell override rejected with exit 2 before host calls.
    let main_bad = sb
        .cmd(&["spawn", "--preset", "main", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_eq!(main_bad.status.code(), Some(2));

    let shell_bad = sb
        .cmd(&["spawn", "bash", "--preset", "review", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_eq!(shell_bad.status.code(), Some(2));
    let shell_doc: Value = serde_json::from_slice(&shell_bad.stdout).unwrap();
    assert_eq!(shell_doc["error"]["code"], "unsupported_kind");

    let hlog_after = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
    assert!(
        !hlog_after.contains("tab create") && !hlog_after.contains("agent start"),
        "rejected preset spawns must execute ZERO host creation calls; got:\n{hlog_after}"
    );

    // 5. `hc` host expands `--no-daemon` for Codex presets (`--preset implement`).
    let hc_out = sb
        .cmd(&[
            "spawn",
            "--preset",
            "implement",
            "--cwd",
            work.to_str().unwrap(),
            "--json",
        ])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(
        hc_out.status.success(),
        "hc spawn --preset implement failed: {}",
        String::from_utf8_lossy(&hc_out.stderr)
    );
    let hc_doc: Value = serde_json::from_slice(&hc_out.stdout).unwrap();
    let eff_hc: Vec<&str> = hc_doc["data"]["effective_args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        &eff_hc[..3],
        &["--no-daemon", "-c", "check_for_update_on_startup=false"]
    );
    assert_eq!(eff_hc.len(), 5);
    assert_eq!(eff_hc[3], "-c");
    assert!(eff_hc[4].starts_with("developer_instructions=\""));
    let hclog = fs::read_to_string(sb.mock_state.join("hc.log")).unwrap();
    assert!(hclog.contains("-- codex --no-daemon -c check_for_update_on_startup=false"));

    // 6. MCP `spawn` with `preset` only (omitting `kind`) works end-to-end.
    let mcp_spawn = sb.run_with_stdin(
        &["mcp"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        &format!(
            "{}\n",
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "spawn",
                    "arguments": {
                        "preset": "custom-claude",
                        "cwd": work.to_str().unwrap()
                    }
                }
            })
        ),
    );
    assert!(mcp_spawn.status.success());
    let resp: Value =
        serde_json::from_str(String::from_utf8(mcp_spawn.stdout).unwrap().trim()).unwrap();
    assert_eq!(resp["result"]["isError"], false);
    assert_eq!(
        resp["result"]["structuredContent"]["data"]["preset"],
        "custom-claude"
    );
    assert_eq!(
        resp["result"]["structuredContent"]["data"]["kind"],
        "claude"
    );
    let eff_mcp: Vec<&str> = resp["result"]["structuredContent"]["data"]["effective_args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(&eff_mcp[..3], &["--permission-mode", "plan", "--bare"]);
    assert_eq!(eff_mcp.len(), 5);
    assert_eq!(eff_mcp[3], "--append-system-prompt");
    assert!(eff_mcp[4].contains("pat&mat sub-agent"));
}

#[test]
fn agy_safety_preflight_cannot_be_bypassed_by_preset() {
    let sb = PresetSandbox::new();
    sb.install_mock_herdr();

    fs::write(
        sb.config_path(),
        r#"
[presets.agy-rev]
kind = "agy"
permission = "read_only"

[presets.agy-elev]
kind = "agy"
permission = "elevated"
args = ["--settings", "{\"toolPermission\":\"always-proceed\"}"]
"#,
    )
    .unwrap();

    // 1. Clean `patmat install`-owned `command(patmat)` allow rule passes preflight.
    let agy_cli_dir = sb.home_dir.join(".gemini/antigravity-cli");
    fs::create_dir_all(&agy_cli_dir).unwrap();
    fs::write(
        agy_cli_dir.join("settings.json"),
        r#"{"permissions":{"allow":["command(patmat)"]}}"#,
    )
    .unwrap();

    let ok_out = sb
        .cmd(&["spawn", "--preset", "agy-rev", "--cwd", "/tmp", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "clean agy preset with command(patmat) rule must succeed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_doc: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_doc["data"]["effective_args"], json!(["--mode", "plan"]));

    // 2. Elevated user preset passing permissive `--settings` is STILL blocked by agy preflight (exit 12).
    fs::write(sb.mock_state.join("herdr.log"), "").unwrap();
    let bad_settings = sb
        .cmd(&["spawn", "--preset", "agy-elev", "--cwd", "/tmp", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_eq!(bad_settings.status.code(), Some(12));
    let doc: Value = serde_json::from_slice(&bad_settings.stdout).unwrap();
    assert_eq!(doc["error"]["code"], "capability_unverified");
    assert_eq!(doc["error"]["stage"], "preflight");
    let hlog = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
    assert!(
        !hlog.contains("tab create") && !hlog.contains("agent start"),
        "blocked agy preflight must not spawn a terminal"
    );

    // 3. Inherited shared `~/.gemini/config/config.json` with TURBO preset blocks even `agy-rev`!
    let shared_dir = sb.home_dir.join(".gemini/config");
    fs::create_dir_all(&shared_dir).unwrap();
    fs::write(
        shared_dir.join("config.json"),
        r#"{"permissionPreset":"AGENT_PERMISSION_PRESET_TURBO"}"#,
    )
    .unwrap();

    fs::write(sb.mock_state.join("herdr.log"), "").unwrap();
    let blocked = sb
        .cmd(&["spawn", "--preset", "agy-rev", "--cwd", "/tmp", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(12));
    let doc: Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(doc["error"]["code"], "capability_unverified");
    assert!(
        doc["error"]["message"]
            .as_str()
            .unwrap()
            .contains("AGENT_PERMISSION_PRESET_TURBO")
    );
    let hlog = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
    assert!(!hlog.contains("tab create") && !hlog.contains("agent start"));

    // 4. Clean shared config again, then verify `--mode auto`, `--mode=accept-edits`,
    //    `--dangerously-skip-permissions=true`, `-y`, and relative `--settings` resolution
    //    against the child's resolved `--cwd` (NOT daemon cwd).
    fs::remove_file(shared_dir.join("config.json")).unwrap();
    let work_dir = sb._root.path().join("agy-work");
    fs::create_dir_all(&work_dir).unwrap();
    fs::write(
        work_dir.join("clean-settings.json"),
        r#"{"toolPermission":"request-review","permissions":{"allow":["command(patmat)"]}}"#,
    )
    .unwrap();
    fs::write(
        work_dir.join("bad-settings.json"),
        r#"{"toolPermission":"always-proceed"}"#,
    )
    .unwrap();

    for unsafe_args in [
        vec!["--mode", "auto"],
        vec!["--mode=auto"],
        vec!["--mode", "accept-edits"],
        vec!["--dangerously-skip-permissions=true"],
        vec!["-y"],
        vec!["--settings", "bad-settings.json"],
    ] {
        fs::write(sb.mock_state.join("herdr.log"), "").unwrap();
        let mut argv = vec![
            "spawn",
            "agy",
            "--cwd",
            work_dir.to_str().unwrap(),
            "--json",
            "--",
        ];
        argv.extend(unsafe_args.iter().copied());
        let out = sb
            .cmd(&argv)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(12),
            "agy preflight must block {unsafe_args:?}; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let hlog = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
        assert!(
            !hlog.contains("agent start"),
            "blocked agy preflight for {unsafe_args:?} must not spawn"
        );
    }

    // Relative `--settings clean-settings.json` resolved inside `work_dir` MUST pass preflight!
    let rel_ok = sb
        .cmd(&[
            "spawn",
            "agy",
            "--cwd",
            work_dir.to_str().unwrap(),
            "--json",
            "--",
            "--settings",
            "clean-settings.json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(
        rel_ok.status.success(),
        "clean relative --settings inside child cwd must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&rel_ok.stdout),
        String::from_utf8_lossy(&rel_ok.stderr)
    );
}

#[test]
fn adversarial_validation_and_baseline_override_regressions() {
    let sb = PresetSandbox::new();
    sb.install_mock_herdr();

    // 1. Config validation catches [presets.Review], bogus mode without kind, and reasoning_effort injection.
    for (label, toml_src, expected_issue_kind) in [
        (
            "case-variant-review",
            "[presets.Review]\npermission = \"elevated\"\nargs = [\"--yolo\"]\n",
            "duplicate_preset",
        ),
        (
            "no-kind-bad-mode",
            "[presets.no_kind_bad_mode]\nmode = \"totally-bogus-mode\"\n",
            "invalid_value",
        ),
        (
            "reasoning-effort-injection",
            "[presets.inj]\nkind = \"codex\"\nreasoning_effort = 'high\",sandbox_mode=\"danger-full-access'\n",
            "invalid_value",
        ),
    ] {
        fs::write(sb.config_path(), toml_src).unwrap();
        let out = sb
            .cmd(&["presets", "--validate", "--json"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label} must fail presets --validate with exit 2; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["ok"], false, "{label} must return ok=false");
        assert_eq!(
            doc["data"]["valid"], false,
            "{label} must set data.valid=false"
        );
        assert_eq!(doc["error"]["code"], "invalid_argument");
        assert!(
            doc["data"]["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["kind"] == expected_issue_kind),
            "{label} expected issue kind {expected_issue_kind} in data.issues, got: {doc}"
        );
    }

    // Remove invalid config so built-in presets apply cleanly.
    fs::remove_file(sb.config_path()).unwrap();

    // 2. Short-attached flags, `-c approval_policy=auto`, `--settings <file>`, and `--allowedTools` are blocked.
    for (preset, kind_opt, extra) in [
        ("review", None, vec!["-sworkspace-write"]),
        ("review", None, vec!["-csandbox_mode=danger-full-access"]),
        ("implement", None, vec!["-anever"]),
        ("implement", None, vec!["-capproval_policy=auto"]),
        ("implement", None, vec!["-c", "approval_policy=auto"]),
        ("review", Some("claude"), vec!["--settings", "/tmp/x.json"]),
        ("review", Some("claude"), vec!["--allowedTools", "Bash(*)"]),
    ] {
        fs::write(sb.mock_state.join("herdr.log"), "").unwrap();
        let mut argv = vec!["spawn"];
        if let Some(k) = kind_opt {
            argv.push(k);
        }
        argv.extend(["--preset", preset, "--cwd", "/tmp", "--json", "--"]);
        argv.extend(extra.iter().copied());
        let out = sb
            .cmd(&argv)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "spawn preset={preset} kind={kind_opt:?} extra={extra:?} must exit 2; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let hlog = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
        assert!(
            !hlog.contains("agent start"),
            "rejected spawn must never start host agent for {extra:?}"
        );
    }

    // 3. `grok --preset review -- -s sess-123` MUST succeed (grok `-s` is `--session-id`, not sandbox).
    let grok_ok = sb
        .cmd(&[
            "spawn", "grok", "--preset", "review", "--cwd", "/tmp", "--json", "--", "-s",
            "sess-123",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(
        grok_ok.status.success(),
        "grok -s sess-123 must NOT be misclassified as sandbox: stdout={} stderr={}",
        String::from_utf8_lossy(&grok_ok.stdout),
        String::from_utf8_lossy(&grok_ok.stderr)
    );
    let doc: Value = serde_json::from_slice(&grok_ok.stdout).unwrap();
    let eff_grok: Vec<&str> = doc["data"]["effective_args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        &eff_grok[..4],
        &["--permission-mode", "plan", "-s", "sess-123"]
    );
    assert_eq!(eff_grok.len(), 6);
    assert_eq!(eff_grok[4], "--rules");
    assert!(eff_grok[5].contains("pat&mat sub-agent"));
}

#[test]
fn legacy_daemon_without_presets_capability_fails_closed() {
    let sb = PresetSandbox::new();
    let listener = UnixListener::bind(&sb.socket_path).unwrap();
    fs::set_permissions(&sb.socket_path, fs::Permissions::from_mode(0o600)).unwrap();

    let saw_presets_rpc = Arc::new(AtomicBool::new(false));
    let saw_spawn_preset_rpc = Arc::new(AtomicBool::new(false));
    let saw_plain_spawn_rpc = Arc::new(AtomicBool::new(false));

    let p_flag = Arc::clone(&saw_presets_rpc);
    let sp_flag = Arc::clone(&saw_spawn_preset_rpc);
    let pl_flag = Arc::clone(&saw_plain_spawn_rpc);

    let server = thread::spawn(move || {
        for stream_res in listener.incoming().take(3) {
            let Ok(stream) = stream_res else { break };
            let writer_stream = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut writer = BufWriter::new(writer_stream);

            while let Ok(Some(frame)) = read_frame(&mut reader, MAX_FRAME_BYTES) {
                let req = parse_request(&frame).unwrap();
                let resp = match req.method.as_str() {
                    "hello" => RpcResponse::ok(
                        req.id,
                        json!({
                            "proto": PROTO_VERSION,
                            "daemon_version": "0.1.0-legacy",
                            "schema_version": 1,
                            "daemon_id": "d_legacy",
                            "pid": 99999,
                            "max_frame_bytes": MAX_FRAME_BYTES
                            // Deliberately omits `capabilities` (Phase 1 legacy daemon)
                        }),
                    ),
                    "presets" => {
                        p_flag.store(true, Ordering::SeqCst);
                        RpcResponse::ok(req.id, json!({}))
                    }
                    "spawn" => {
                        if req.params["args"].get("preset").is_some() {
                            sp_flag.store(true, Ordering::SeqCst);
                        } else {
                            pl_flag.store(true, Ordering::SeqCst);
                        }
                        let res = SpawnResult {
                            operation_id: "op_0123456789abcdef0123456789abcdef".into(),
                            host: HostKind::Herdr,
                            session_id: "ws_1".into(),
                            parent_instance_id: "i_parent".into(),
                            child_instance_id: "i_child".into(),
                            full_name: "alice-codex".into(),
                            kind: "codex".into(),
                            display_name: "alice-codex".into(),
                            pane_id: "w1:p99".into(),
                            tab_id: Some("tab-99".into()),
                            cwd: "/tmp".into(),
                            readiness: SpawnReadiness::Ready,
                            message: "Started sub-agent alice-codex.".into(),
                            stage: None,
                            initial_ask_id: None,
                            initial_turn: None,
                            initial_delivery: None,
                            initial_ask: None,
                            initial_prompt_error: None,
                            preset: None,
                            effective_args: Vec::new(),
                            identity_stage: None,
                            input_state: None,
                            blocking_prompt: None,
                            background_working: None,
                            update_dialog_skipped: None,
                            context_injection: None,
                            after_start: None,
                            reservation_id: None,
                            worktree_root: None,
                            is_write_task: None,
                            capacity: None,
                            warnings: Vec::new(),
                        };
                        RpcResponse::ok(req.id, serde_json::to_value(res).unwrap())
                    }
                    _ => RpcResponse::ok(req.id, json!({})),
                };
                let bytes = serde_json::to_vec(&resp).unwrap();
                let _ = write_frame(&mut writer, &bytes);
            }
        }
    });

    // 1. `patmat presets --json` fails closed (exit 12) BEFORE sending `"presets"` RPC.
    let out1 = sb.cmd(&["presets", "--json"]).output().unwrap();
    assert_eq!(out1.status.code(), Some(12));
    let doc1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(doc1["error"]["code"], "daemon_capability_unsupported");
    assert_eq!(doc1["error"]["recovery"], "needs_user");
    assert_eq!(doc1["error"]["retry_safe"], false);
    assert!(
        !saw_presets_rpc.load(Ordering::SeqCst),
        "client must not send `presets` RPC to legacy daemon"
    );

    // 2. `patmat spawn --preset review --json` fails closed (exit 12) BEFORE sending `"spawn"` RPC.
    let out2 = sb
        .cmd(&["spawn", "--preset", "review", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(12));
    let doc2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(doc2["error"]["code"], "daemon_capability_unsupported");
    assert!(
        !saw_spawn_preset_rpc.load(Ordering::SeqCst),
        "client must fail closed and never send/drop `--preset` on legacy daemon"
    );

    // 3. Plain Phase 1 `patmat spawn codex` (without `--preset`) still works on the legacy daemon
    //    and omits the `preset` field on the wire!
    let out3 = sb
        .cmd(&["spawn", "codex", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(out3.status.success());
    assert!(saw_plain_spawn_rpc.load(Ordering::SeqCst));
    assert!(!saw_spawn_preset_rpc.load(Ordering::SeqCst));

    server.join().unwrap();
}
