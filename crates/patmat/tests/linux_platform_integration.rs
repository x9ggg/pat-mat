//! Cross-host deterministic integration tests for Phase 3 Issue #50
//! (`[47] Linux x64 与 arm64 发行、认证和服务安装`; parent #3; ADRs 0004, 0005, 0008, 0009).
//!
//! Runs cleanly on macOS, Linux x64, and Linux arm64 inside strictly isolated temp sandboxes
//! (zero mutations to user dotfiles, `~/.config/systemd/user`, global toolchains, or live daemons;
//! zero paid live LLM calls):
//!
//! 1. `linux_x64_and_arm64_release_packaging_six_point_verification_and_ci_matrix`:
//!    Packages `linux-x64` (`e_machine=62`) and `linux-arm64` (`e_machine=183`) separately via
//!    `scripts/package-linux-release.sh`, verifies ALL 6 bundle dimensions (`version`,
//!    `architecture`, `launcher`, `manifest`, `permissions`, `integrity`) separately for each
//!    architecture, verifies `packaging/linux/io.patmat.manage.policy` enforces non-cached
//!    `auth_self`, rejects cross-arch substitution and tampering, and validates that
//!    `.github/workflows/linux-release.yml` defines strictly separate `linux-x64` and
//!    `linux-arm64` jobs/runners.
//! 2. `linux_systemd_service_policy_lifecycle_passive_status_restart_and_queue_gate`:
//!    Verifies `patmatd.service` unit policy for both `linux-x64` and `linux-arm64`
//!    (`Restart=on-failure`, `SuccessExitStatus=0`, `KillMode=process`, `TimeoutStopSec=65`,
//!    `UMask=0077`, `WantedBy=default.target`), passive zero-wake `daemon status` and
//!    `doctor --no-start`, login auto-start, manual stop suppressing same-session immediate
//!    relaunch while allowing new login session re-enable, `daemon restart` generation handoff,
//!    in-flight uninstall default pause vs `--continue-with-active-work` personal-data
//!    preservation, and `queue-resume-gate.json` blocking old-queue auto-delivery until explicit
//!    `patmat daemon resume-queue --confirm`.
//! 3. `linux_all_13_explicit_management_cli_ops_auth_fail_closed_and_negatives`:
//!    Exercises ALL 13 explicit management CLI operations end-to-end against compiled `patmat-rs`
//!    with an isolated daemon and mock `herdr` host (`who`, `peek`, `send`, `ask`, `start`,
//!    `interrupt`, `answer`, `rename`, `close`, `result`, `tasks`, `cancel`, `resolve-delivery`),
//!    plus fail-closed local auth deny/timeout, `--yes` rejection, and unauthorized ambient env
//!    non-escalation.
//! 4. `linux_desktop_install_plans_and_from_source_ref_pinning`:
//!    Verifies per-client 4-desktop selection (`claude-desktop`, `antigravity-desktop`,
//!    `codex-desktop`, `deepseek-desktop`) in zero-write `patmat install --dry-run --json` and
//!    `install.sh --from-source --dry-run --json` with `PATMAT_REF` for both Linux architectures.

#![cfg(feature = "test-support")]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use patmat_core::service::{ServiceManagerKind, ServiceUnitPolicy, TargetPlatform};
use serde_json::{Value, json};
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn short_tmp_base() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/private/tmp")
    } else if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    }
}

fn write_exec(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn write_minimal_elf64(path: &Path, machine_le: [u8; 2]) {
    let mut bytes = [0u8; 64];
    bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    bytes[4] = 2; // ELFCLASS64
    bytes[5] = 1; // ELFDATA2LSB
    bytes[6] = 1; // EV_CURRENT
    bytes[16] = 2; // ET_EXEC
    bytes[18] = machine_le[0];
    bytes[19] = machine_le[1];
    bytes[20] = 1; // EV_CURRENT
    bytes[52] = 64; // e_ehsize
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn parse_json_stdout(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON stdout ({e}):\nstatus={:?}\nstdout={}\nstderr={}",
            out.status.code(),
            text,
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn wait_until(timeout: Duration, desc: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(30));
    }
    panic!("timed out waiting for: {desc}");
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, (u64, SystemTime)> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, (u64, SystemTime)>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            let rel = p.strip_prefix(base).unwrap_or(&p).to_path_buf();
            if meta.file_type().is_dir() {
                walk(base, &p, out);
            } else {
                out.insert(
                    rel,
                    (
                        meta.len(),
                        meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    ),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn jq_dir_or_default() -> String {
    Command::new("which")
        .arg("jq")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| {
            Path::new(s.trim())
                .parent()
                .map(|p| p.display().to_string())
        })
        .unwrap_or_else(|| "/opt/homebrew/bin".into())
}

struct LinuxTestSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    config_dir: PathBuf,
    state_dir: PathBuf,
    mock_state: PathBuf,
    socket_path: PathBuf,
    project_dir: PathBuf,
    shim_path: PathBuf,
}

impl LinuxTestSandbox {
    fn new(prefix: &str) -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(short_tmp_base())
            .unwrap();
        fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let bin_dir = root.path().join("bin");
        let home_dir = root.path().join("home");
        let config_dir = home_dir.join(".config/patmat");
        let state_dir = home_dir.join(".local/state/patmat");
        let mock_state = root.path().join("mock-state");
        let project_dir = root.path().join("proj-linux");
        let repo_fixture = root.path().join("repo-fixture");
        for d in [
            &bin_dir,
            &home_dir,
            &config_dir,
            &state_dir,
            &mock_state,
            &project_dir,
            &repo_fixture.join("scripts"),
            &repo_fixture.join("mods/patmat"),
            &home_dir.join(".config/herdr-app"),
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let shim_path = repo_fixture.join("scripts/patmat");
        fs::copy(repo_root().join("scripts/patmat"), &shim_path).unwrap();
        fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            repo_fixture.join("SKILL.md"),
            "---\nname: pat-mat\ndescription: linux test skill\n---\n",
        )
        .unwrap();
        fs::copy(
            repo_root().join("mods/patmat/main.js"),
            repo_fixture.join("mods/patmat/main.js"),
        )
        .unwrap();
        fs::copy(
            repo_root().join("mods/patmat/mod.json"),
            repo_fixture.join("mods/patmat/mod.json"),
        )
        .unwrap();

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

        let socket_path = sock_dir.path().join("d.sock");
        let sb = Self {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            config_dir,
            state_dir,
            mock_state,
            socket_path,
            project_dir,
            shim_path,
        };
        sb.set_auth_policy(json!({"mode": "approve"}));
        sb.install_mock_herdr();
        sb.install_dummy_cli("claude");
        sb.install_dummy_cli("codex");
        sb.seed_agents();
        sb
    }

    fn patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    fn path_env(&self) -> String {
        format!(
            "{}:{}:/usr/bin:/bin:/usr/sbin:/sbin",
            self.bin_dir.display(),
            jq_dir_or_default()
        )
    }

    fn set_auth_policy(&self, policy: Value) {
        fs::write(
            self.state_dir.join("test_auth_policy.json"),
            serde_json::to_string(&policy).unwrap(),
        )
        .unwrap();
    }

    fn install_dummy_cli(&self, name: &str) {
        write_exec(
            &self.bin_dir.join(name),
            &format!(
                "#!/usr/bin/env bash\nif [ \"${{1:-}}\" = \"--version\" ]; then printf '{name} 1.0.0\\n'; fi\nexit 0\n"
            ),
        );
    }

    fn seed_agents(&self) {
        let proj = self.project_dir.to_string_lossy().into_owned();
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
                            "cwd": proj,
                            "tab_id": "tab-lead",
                            "terminal_id": "term_lead_1",
                            "state_change_seq": 1,
                            "agent_session": {
                                "agent": "claude",
                                "source": "herdr:claude",
                                "kind": "id",
                                "value": "sess-lead-50"
                            },
                            "tokens": {"name": "lead", "short": "Lead", "role": "coordinator"}
                        },
                        {
                            "pane_id": "w1:p2",
                            "name": "peer",
                            "agent": "claude",
                            "agent_status": "idle",
                            "cwd": proj,
                            "tab_id": "tab-peer",
                            "terminal_id": "term_peer_1",
                            "state_change_seq": 1,
                            "agent_session": {
                                "agent": "claude",
                                "source": "herdr:claude",
                                "kind": "id",
                                "value": "sess-peer-50"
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

    fn set_agent_status(&self, pane_id: &str, status: &str) {
        let raw = fs::read_to_string(self.mock_state.join("agents.json")).unwrap();
        let mut doc: Value = serde_json::from_str(&raw).unwrap();
        if let Some(arr) = doc["result"]["agents"].as_array_mut() {
            for a in arr {
                if a["pane_id"].as_str() == Some(pane_id) {
                    a["agent_status"] = json!(status);
                    let seq = a["state_change_seq"].as_u64().unwrap_or(1) + 1;
                    a["state_change_seq"] = json!(seq);
                }
            }
        }
        fs::write(
            self.mock_state.join("agents.json"),
            serde_json::to_string(&doc).unwrap(),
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
  integration)
    if [ "${2:-}" = status ]; then
      printf 'claude: current (/mock)\ncodex: current (/mock)\n'
    fi
    exit 0
    ;;
  server)
    exit 0
    ;;
  session)
    if [ "${2:-}" = list ] && [ -f "$state/sessions.json" ]; then
      cat "$state/sessions.json"
    fi
    ;;
  workspace)
    if [ "${2:-}" = list ]; then
      printf '{"result":{"workspaces":[{"workspace_id":"ws-main","focused":true}]}}\n'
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
        if [ -f "$state/malformed_prompt_once_${pane}" ]; then
          rm -f "$state/malformed_prompt_once_${pane}"
          rmdir "$alock"
          printf 'truncated-non-json-receipt\n'
          exit 0
        fi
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
        read_lines=""
        while [ $# -gt 0 ]; do
          case "$1" in
            --lines) read_lines=$2; shift 2 ;;
            *) shift ;;
          esac
        done
        if [ -f "$state/screen_${target}" ]; then
          if [ -n "$read_lines" ]; then
            tail -n "$read_lines" "$state/screen_${target}"
          else
            cat "$state/screen_${target}"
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
          alock="$state/agents.lock"
          while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
          tmp=$(mktemp)
          jq --arg p "$target" \
            '.result.agents |= map(if .pane_id == $p then .agent_status = "idle" | .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' \
            "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
          rmdir "$alock"
          printf '{"result":{"ok":true}}\n'
          exit 0
        fi
        printf '%s %s\n' "$target" "$keys_joined" >>"$state/herdr_dialog_keys.log"
        if [ -f "$state/screen_after_keys_${target}" ]; then
          cp "$state/screen_after_keys_${target}" "$state/screen_${target}"
          rm -f "$state/screen_after_keys_${target}"
        fi
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg p "$target" \
          '.result.agents |= map(if .pane_id == $p then .agent_status = "working" | .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
        printf '{"result":{"ok":true}}\n'
        ;;
      start)
        name=$1; kind="claude"; pane=""; cwd="/tmp"; shift
        while [ $# -gt 0 ]; do
          case "$1" in
            --kind) kind=$2; shift 2 ;;
            --pane) pane=$2; shift 2 ;;
            --cwd) cwd=$2; shift 2 ;;
            --) shift; break ;;
            *) shift ;;
          esac
        done
        seq=$(cat "$state/spawn_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/spawn_seq"
        tab_id=$(cat "$state/tab_for_${pane}" 2>/dev/null || echo "tab-new-${seq}")
        sess_val="sess-${pane}-${name}-${seq}"
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg sv "$sess_val" --arg cwd "$cwd" \
          '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:$cwd, tab_id:$tab, terminal_id:("term_" + $p + "_" + $sv), state_change_seq:1, agent_session:{agent:$k, source:("herdr:" + $k), kind:"id", value:$sv}, tokens:{name:$n, short:$n}}]' \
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
        printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"ws-main"}}}\n' "$1"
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
              if [ "$k" = "name" ]; then
                jq --arg p "$pane" --arg k "$k" --arg v "$v" \
                  '.result.agents |= map(if .pane_id == $p then .name = $v | .tokens = ((.tokens // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp2"
              else
                jq --arg p "$pane" --arg k "$k" --arg v "$v" \
                  '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp2"
              fi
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
    esac
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("herdr"), script);
    }

    fn base_cmd(&self) -> Command {
        let mut cmd = Command::new(self.patmat_bin());
        cmd.env_clear()
            .env("PATH", self.path_env())
            .env("HOME", &self.home_dir)
            .env("XDG_CONFIG_HOME", self.home_dir.join(".config"))
            .env("XDG_STATE_HOME", self.home_dir.join(".local/state"))
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_STATE_DIR", &self.state_dir)
            .env("PATMAT_CONFIG_DIR", &self.config_dir)
            .env("PATMAT_SOCKET", &self.socket_path)
            .env("PATMAT_SHIM_PATH", &self.shim_path)
            .env("MOCK_STATE", &self.mock_state)
            .env("PATMAT_TEST_TTY", "/dev/pts/3");
        cmd
    }

    fn run_cli(&self, args: &[&str]) -> Output {
        self.base_cmd().args(args).output().unwrap()
    }

    fn run_cli_with_stdin(&self, args: &[&str], stdin_body: &str) -> Output {
        let mut child = self
            .base_cmd()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin_body.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn spawn_daemon(&self, login_session_id: &str, extra_args: &[&str]) -> Child {
        self.base_cmd()
            .env("PATMAT_LOGIN_SESSION_ID", login_session_id)
            .args(["daemon", "run"])
            .args(extra_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn wait_daemon_ready(&self) {
        wait_until(Duration::from_secs(5), "daemon ready", || {
            let out = self.run_cli(&["daemon", "status", "--json"]);
            out.status.success()
        });
    }

    fn delivery_count(&self) -> usize {
        fs::read_to_string(self.mock_state.join("herdr_deliveries.jsonl"))
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    }
}

#[test]
fn linux_x64_and_arm64_release_packaging_six_point_verification_and_ci_matrix() {
    let tmp = TempDir::new().unwrap();
    let fake_x64 = tmp.path().join("patmat-rs-x64");
    let fake_arm64 = tmp.path().join("patmat-rs-arm64");
    write_minimal_elf64(&fake_x64, [0x3e, 0x00]); // EM_X86_64
    write_minimal_elf64(&fake_arm64, [0xb7, 0x00]); // EM_AARCH64

    let dist_dir = tmp.path().join("dist");
    let pkg_script = repo_root().join("scripts/package-linux-release.sh");
    let patmat_bin = PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"));

    let pkg_ver = env!("CARGO_PKG_VERSION");

    // 1. Package linux-x64 and linux-arm64 strictly separately into one dist directory.
    let out_x64 = Command::new("/bin/bash")
        .arg(&pkg_script)
        .args([
            "--target",
            "linux-x64",
            "--version",
            pkg_ver,
            "--binary",
            fake_x64.to_str().unwrap(),
            "--out-dir",
            dist_dir.to_str().unwrap(),
            "--verifier-bin",
            patmat_bin.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_x64.status.success(),
        "package linux-x64 failed: {}",
        String::from_utf8_lossy(&out_x64.stderr)
    );

    let out_arm64 = Command::new("/bin/bash")
        .arg(&pkg_script)
        .args([
            "--target",
            "linux-arm64",
            "--version",
            pkg_ver,
            "--binary",
            fake_arm64.to_str().unwrap(),
            "--out-dir",
            dist_dir.to_str().unwrap(),
            "--append-checksums",
            "--verifier-bin",
            patmat_bin.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_arm64.status.success(),
        "package linux-arm64 failed: {}",
        String::from_utf8_lossy(&out_arm64.stderr)
    );

    let sums = fs::read_to_string(dist_dir.join("SHA256SUMS")).unwrap();
    assert!(sums.contains(&format!("patmat-{pkg_ver}-linux-x64.tar.gz")));
    assert!(sums.contains(&format!("patmat-{pkg_ver}-linux-arm64.tar.gz")));

    // 2. Unpack each target separately and verify ALL 6 bundle dimensions + Polkit policy XML.
    for (target, opposite) in [("linux-x64", "linux-arm64"), ("linux-arm64", "linux-x64")] {
        let unpack = tmp.path().join(format!("unpack-{target}"));
        fs::create_dir_all(&unpack).unwrap();
        let archive = dist_dir.join(format!("patmat-{pkg_ver}-{target}.tar.gz"));
        let tar_out = Command::new("tar")
            .args([
                "-xzf",
                archive.to_str().unwrap(),
                "-C",
                unpack.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(tar_out.status.success(), "tar unpack {target} failed");

        let verify = Command::new(&patmat_bin)
            .args([
                "install",
                "--verify-bundle",
                unpack.to_str().unwrap(),
                "--target",
                target,
                "--expected-version",
                pkg_ver,
                "--archive",
                archive.to_str().unwrap(),
                "--checksums",
                dist_dir.join("SHA256SUMS").to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "6-point verify for {target} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&verify.stdout),
            String::from_utf8_lossy(&verify.stderr)
        );
        let vj = parse_json_stdout(&verify);
        assert_eq!(vj["ok"], json!(true));
        let checks = vj["data"]["checks"].as_array().unwrap();
        for dim in [
            "version",
            "architecture",
            "launcher",
            "manifest",
            "permissions",
            "integrity",
        ] {
            let found = checks
                .iter()
                .find(|c| c["check"].as_str() == Some(dim))
                .unwrap_or_else(|| panic!("missing check {dim} in {vj}"));
            assert_eq!(
                found["ok"],
                json!(true),
                "{target} check {dim} must pass: {found}"
            );
        }

        // Verify Polkit policy XML is bundled, manifested, and enforces non-cached auth_self.
        let policy_path = unpack.join("packaging/linux/io.patmat.manage.policy");
        let policy_xml = fs::read_to_string(&policy_path).unwrap();
        assert!(policy_xml.contains("id=\"io.patmat.manage.authorize\""));
        assert!(policy_xml.contains("<allow_any>no</allow_any>"));
        assert!(policy_xml.contains("<allow_inactive>auth_self</allow_inactive>"));
        assert!(policy_xml.contains("<allow_active>auth_self</allow_active>"));
        assert!(!policy_xml.contains("auth_self_keep"));
        assert!(!policy_xml.contains("<allow_active>yes</allow_active>"));

        // Cross-arch substitution MUST fail closed on architecture dimension!
        let cross = Command::new(&patmat_bin)
            .args([
                "install",
                "--verify-bundle",
                unpack.to_str().unwrap(),
                "--target",
                opposite,
                "--expected-version",
                pkg_ver,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            !cross.status.success(),
            "{target} bundle must NOT pass verification for {opposite}"
        );
        let cj = parse_json_stdout(&cross);
        let arch_check = cj["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["check"].as_str() == Some("architecture"))
            .unwrap();
        assert_eq!(arch_check["ok"], json!(false));

        // Wrong version MUST fail version check.
        let bad_ver = Command::new(&patmat_bin)
            .args([
                "install",
                "--verify-bundle",
                unpack.to_str().unwrap(),
                "--target",
                target,
                "--expected-version",
                "9.9.9",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(!bad_ver.status.success());

        // Permission tamper (-x on bin/patmat-rs) MUST fail permissions check.
        fs::set_permissions(
            unpack.join("bin/patmat-rs"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let bad_perm = Command::new(&patmat_bin)
            .args([
                "install",
                "--verify-bundle",
                unpack.to_str().unwrap(),
                "--target",
                target,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(!bad_perm.status.success());
        fs::set_permissions(
            unpack.join("bin/patmat-rs"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        // Symlink tamper MUST fail closed.
        let decoy = tmp.path().join(format!("decoy-{target}.md"));
        fs::write(&decoy, "# decoy\n").unwrap();
        fs::remove_file(unpack.join("SKILL.md")).unwrap();
        symlink(&decoy, unpack.join("SKILL.md")).unwrap();
        let bad_sym = Command::new(&patmat_bin)
            .args([
                "install",
                "--verify-bundle",
                unpack.to_str().unwrap(),
                "--target",
                target,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(!bad_sym.status.success());
    }

    // 3. Verify CI workflow defines strictly separate linux-x64 and linux-arm64 jobs/runners.
    let wf = fs::read_to_string(repo_root().join(".github/workflows/linux-release.yml")).unwrap();
    assert!(wf.contains("linux-x64:"));
    assert!(wf.contains("runs-on: ubuntu-24.04"));
    assert!(wf.contains("x86_64-unknown-linux-gnu"));
    assert!(wf.contains("linux-arm64:"));
    assert!(wf.contains("runs-on: ubuntu-24.04-arm"));
    assert!(wf.contains("aarch64-unknown-linux-gnu"));
    assert!(wf.contains("scripts/package-linux-release.sh"));
    assert!(wf.contains("/bin/bash tests/run.sh"));
}

#[test]
fn linux_systemd_service_policy_lifecycle_passive_status_restart_and_queue_gate() {
    // 1. Verify patmatd.service unit rendering & policy for BOTH linux-x64 and linux-arm64.
    for platform in [TargetPlatform::LinuxX64, TargetPlatform::LinuxArm64] {
        assert_eq!(
            platform.service_manager_kind(),
            ServiceManagerKind::SystemdUser
        );
        assert_eq!(
            platform.default_service_unit_rel_path(),
            ".config/systemd/user/patmatd.service"
        );
        let enabled = ServiceUnitPolicy::default()
            .render_unit_preview(platform, "/home/dev/.local/bin/patmat-rs");
        assert!(enabled.contains("Restart=on-failure"));
        assert!(enabled.contains("SuccessExitStatus=0"));
        assert!(enabled.contains("KillMode=process"));
        assert!(enabled.contains("TimeoutStopSec=65"));
        assert!(enabled.contains("UMask=0077"));
        assert!(enabled.contains("WantedBy=default.target"));
        assert!(!enabled.contains("Restart=always"));
        assert!(!enabled.contains("token"));
        assert!(!enabled.contains("password"));

        let no_autostart = ServiceUnitPolicy {
            run_at_login: false,
            ..ServiceUnitPolicy::default()
        }
        .render_unit_preview(platform, "/home/dev/.local/bin/patmat-rs");
        assert!(!no_autostart.contains("WantedBy=default.target"));

        // Escaping parity: systemd preview escapes `\`, `"`, `%` and rejects control chars.
        let escaped = ServiceUnitPolicy::default()
            .render_unit_preview(platform, r#"/home/100%/"quoted"\bin/patmat-rs"#);
        assert!(escaped.contains(
            r#"ExecStart="/home/100%%/\"quoted\"\\bin/patmat-rs" daemon run --login-autostart"#
        ));
        assert!(
            ServiceUnitPolicy::default()
                .try_render_unit_preview(platform, "/home/dev/bin/patmat-rs\nRestart=always")
                .is_err()
        );
        let rejected = ServiceUnitPolicy::default()
            .render_unit_preview(platform, "/home/dev/bin/patmat-rs\nRestart=always");
        assert!(!rejected.contains("ExecStart="));
        assert!(!rejected.contains("\nRestart=always"));
    }

    // 2. Passive zero-wake checks on absent runtime/state dirs MUST create ZERO files/dirs.
    let sb = LinuxTestSandbox::new("pm50svc-");
    let absent_root = sb._root.path().join("absent-passive-check");
    let absent_state = absent_root.join("state");
    let absent_sock = absent_root.join("rt/d.sock");
    let passive_status = sb
        .base_cmd()
        .env("PATMAT_STATE_DIR", &absent_state)
        .env("PATMAT_SOCKET", &absent_sock)
        .args(["daemon", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(passive_status.status.code(), Some(4));
    assert!(!absent_root.exists(), "daemon status must be zero-wake");

    let passive_doctor = sb
        .base_cmd()
        .env("PATMAT_STATE_DIR", &absent_state)
        .env("PATMAT_SOCKET", &absent_sock)
        .args(["doctor", "--no-start", "--json"])
        .output()
        .unwrap();
    assert!(
        passive_doctor.status.code() == Some(0) || passive_doctor.status.code() == Some(1),
        "doctor --no-start exited {:?}",
        passive_doctor.status.code()
    );
    assert!(!absent_root.exists(), "doctor --no-start must be zero-wake");

    // 3. Login auto-start -> manual stop suppresses immediate same-session relaunch -> new login
    //    session re-enables auto-start -> restart increments generation cleanly.
    let mut d1 = sb.spawn_daemon("linux-boot1-sd1", &["--login-autostart"]);
    sb.wait_daemon_ready();

    let st1 = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"]));
    assert_eq!(st1["ok"], json!(true));
    let gen1 = st1["data"]["generation"].as_u64().unwrap();
    assert!(gen1 >= 1);

    let stop_out = sb.run_cli(&["daemon", "stop", "--json"]);
    assert!(
        stop_out.status.success(),
        "daemon stop failed: {}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    let _ = d1.wait();

    // Same login session: --login-autostart and --service-restart exit 0 WITHOUT binding socket!
    for flag in ["--login-autostart", "--service-restart"] {
        let suppressed = sb
            .base_cmd()
            .env("PATMAT_LOGIN_SESSION_ID", "linux-boot1-sd1")
            .args(["daemon", "run", flag])
            .output()
            .unwrap();
        assert!(
            suppressed.status.success(),
            "manual-stop suppressed {flag} must exit 0 cleanly (no systemd Restart=on-failure loop)"
        );
        assert!(
            !sb.socket_path.exists(),
            "suppressed {flag} must NOT re-bind socket"
        );
    }

    // New login session re-enables login auto-start cleanly!
    let mut d2 = sb.spawn_daemon("linux-boot1-sd2", &["--login-autostart"]);
    sb.wait_daemon_ready();

    let restart_out = sb.run_cli(&["daemon", "restart", "--json"]);
    assert!(
        restart_out.status.success(),
        "daemon restart failed: {}",
        String::from_utf8_lossy(&restart_out.stderr)
    );
    let _ = d2.wait();
    sb.wait_daemon_ready();
    let st2 = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"]));
    let gen2 = st2["data"]["generation"].as_u64().unwrap();
    assert!(gen2 > gen1, "daemon restart must increment generation");

    // 4. Queue work while peer is busy -> uninstall --dry-run (zero writes) -> default uninstall
    //    pauses -> --continue-with-active-work preserves personal data & arms queue-resume-gate ->
    //    reinstall/relogin does NOT auto-deliver -> explicit `daemon resume-queue --confirm`
    //    delivers eligible queued item!
    sb.set_agent_status("w1:p2", "working");
    let queued_send = sb.run_cli_with_stdin(
        &["manage", "send", "peer", "-s", "linux-queued", "--json"],
        "Queued body awaiting explicit post-reinstall confirmation",
    );
    assert!(
        queued_send.status.success(),
        "queued manage send failed: {}",
        String::from_utf8_lossy(&queued_send.stderr)
    );
    assert_eq!(
        sb.delivery_count(),
        0,
        "busy peer must keep item queued, not delivered"
    );

    let before_dry: BTreeMap<_, _> = snapshot_tree(&sb.home_dir)
        .into_iter()
        .filter(|(p, _)| {
            let s = p.to_string_lossy();
            !s.ends_with("state.sqlite3-wal") && !s.ends_with("state.sqlite3-shm")
        })
        .collect();
    let dry_uninst = sb.run_cli(&["uninstall", "--dry-run", "--json"]);
    let dry_j = parse_json_stdout(&dry_uninst);
    assert_eq!(
        dry_j["data"]["uninstall_impact"]["pause_by_default"],
        json!(true),
        "uninstall --dry-run must advertise active-work pause guard: {dry_j}"
    );
    assert_eq!(
        dry_j["data"]["uninstall_impact"]["work"]["queued_count"],
        json!(1)
    );
    let after_dry: BTreeMap<_, _> = snapshot_tree(&sb.home_dir)
        .into_iter()
        .filter(|(p, _)| {
            let s = p.to_string_lossy();
            !s.ends_with("state.sqlite3-wal") && !s.ends_with("state.sqlite3-shm")
        })
        .collect();
    assert_eq!(
        before_dry, after_dry,
        "uninstall --dry-run must perform zero writes"
    );
    assert!(
        !sb.state_dir.join("queue-resume-gate.json").exists(),
        "uninstall --dry-run must NOT arm queue-resume-gate.json"
    );

    // Default uninstall pauses cleanly because active queued work exists.
    let paused_uninst = sb.run_cli(&["uninstall", "--json"]);
    assert!(
        !paused_uninst.status.success(),
        "default uninstall must pause when active queued work exists"
    );

    // Explicit --continue-with-active-work proceeds, preserves personal data, and arms gate.
    let proceed_uninst = sb.run_cli(&["uninstall", "--continue-with-active-work", "--json"]);
    assert!(
        proceed_uninst.status.success(),
        "uninstall --continue-with-active-work failed: stdout={} stderr={}",
        String::from_utf8_lossy(&proceed_uninst.stdout),
        String::from_utf8_lossy(&proceed_uninst.stderr)
    );
    assert!(
        sb.state_dir.join("queue-resume-gate.json").is_file(),
        "queue-resume-gate.json must be armed after uninstall with active queued work"
    );
    assert!(
        sb.config_dir.is_dir(),
        "personal config dir must be preserved"
    );
    assert!(
        sb.state_dir.is_dir(),
        "personal state dir must be preserved"
    );

    // Stop daemon, mark peer idle, simulate reinstall + login-autostart: old queue MUST stay paused!
    let _ = sb.run_cli(&["daemon", "stop", "--json"]);
    sb.set_agent_status("w1:p2", "idle");
    let mut d3 = sb.spawn_daemon("linux-boot2-sd1", &["--login-autostart"]);
    sb.wait_daemon_ready();
    thread::sleep(Duration::from_millis(450));
    assert_eq!(
        sb.delivery_count(),
        0,
        "reinstall + login-autostart MUST NOT auto-deliver pre-uninstall queued work"
    );

    // Explicit confirmation resumes eligible queued work cleanly.
    let resume_out = sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"]);
    assert!(
        resume_out.status.success(),
        "daemon resume-queue --confirm failed: {}",
        String::from_utf8_lossy(&resume_out.stderr)
    );
    wait_until(
        Duration::from_secs(5),
        "resumed queued task delivered to idle peer",
        || sb.delivery_count() >= 1,
    );

    let _ = sb.run_cli(&["daemon", "stop", "--json"]);
    let _ = d3.wait();
}

#[test]
fn linux_all_13_explicit_management_cli_ops_auth_fail_closed_and_negatives() {
    let sb = LinuxTestSandbox::new("pm50m13-");
    let mut daemon = sb.spawn_daemon("linux-m13-session", &[]);
    sb.wait_daemon_ready();

    // 0. Fail-closed auth negatives BEFORE granting approval:
    //    - auth deny -> exit 9 (auth_denied), ZERO host calls
    //    - auth timeout -> exit 9 (auth_denied), ZERO host calls
    //    - `--yes` -> exit 2 (usage), NEVER bypasses auth
    //    - forged ambient env (`PATMAT_MANAGE=1`, `PATMAT_ADMIN_TOKEN`) on ordinary CLI never escalates
    let host_log_before = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    sb.set_auth_policy(json!({"mode": "deny"}));
    let denied = sb.run_cli(&["manage", "who", "--json"]);
    assert_eq!(denied.status.code(), Some(9));
    assert_eq!(
        parse_json_stdout(&denied)["error"]["code"],
        json!("auth_denied")
    );

    sb.set_auth_policy(json!({"mode": "timeout"}));
    let timed_out = sb.run_cli(&["manage", "who", "--json"]);
    assert_eq!(timed_out.status.code(), Some(9));
    assert_eq!(
        parse_json_stdout(&timed_out)["error"]["code"],
        json!("auth_denied")
    );

    sb.set_auth_policy(json!({"mode": "approve"}));
    let yes_bypass = sb.run_cli(&["manage", "--yes", "who", "--json"]);
    assert_eq!(yes_bypass.status.code(), Some(2));

    let forged_ambient = sb
        .base_cmd()
        .env("PATMAT_MANAGE", "1")
        .env("PATMAT_ADMIN_TOKEN", "forged-secret")
        .args(["who", "--json"])
        .output()
        .unwrap();
    assert!(
        !forged_ambient.status.success(),
        "ordinary `patmat who` outside host must never escalate via ambient env"
    );
    let host_log_after = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    assert_eq!(
        host_log_before, host_log_after,
        "denied/timed-out/rejected management auth must make ZERO host calls"
    );

    // 1. `who` (`list_agents`)
    let who = sb.run_cli(&["manage", "who", "--json"]);
    assert!(
        who.status.success(),
        "manage who failed: {}",
        String::from_utf8_lossy(&who.stderr)
    );
    let who_j = parse_json_stdout(&who);
    assert_eq!(who_j["ok"], json!(true));
    assert!(who_j["data"]["agents"].as_array().unwrap().len() >= 2);

    // 2. `peek` (`peek_agent`) on a blocked permission dialog -> issues one-shot `prompt_id`
    sb.set_agent_status("w1:p1", "blocked");
    fs::write(
        sb.mock_state.join("screen_w1:p1"),
        "Tool permission\nDo you want to run command `cargo test`?\n❯ 1. Yes\n  2. Always allow\n  3. No\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("screen_after_keys_w1:p1"),
        "Running cargo test...\n",
    )
    .unwrap();
    let peek = sb.run_cli(&["manage", "peek", "lead", "--lines", "20", "--json"]);
    assert!(
        peek.status.success(),
        "manage peek failed: {}",
        String::from_utf8_lossy(&peek.stderr)
    );
    let peek_j = parse_json_stdout(&peek);
    let prompt_id = peek_j["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap_or_else(|| {
            panic!("blocked permission dialog must emit one-shot prompt_id: {peek_j}")
        })
        .to_string();

    // 3. `answer` (`answer_dialog`) with constrained choice `1`
    let ans = sb.run_cli(&[
        "manage",
        "answer",
        "lead",
        "--prompt-id",
        &prompt_id,
        "--choice",
        "1",
        "--json",
    ]);
    assert!(
        ans.status.success(),
        "manage answer failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ans.stdout),
        String::from_utf8_lossy(&ans.stderr)
    );
    sb.set_agent_status("w1:p1", "idle");

    // 4. `send` (`send_message`) to idle `peer` -> marks `peer` working
    let send = sb.run_cli_with_stdin(
        &["manage", "send", "peer", "-s", "op4-send", "--json"],
        "Execute Linux op4 verification step",
    );
    assert!(
        send.status.success(),
        "manage send failed: {}",
        String::from_utf8_lossy(&send.stderr)
    );
    let send_j = parse_json_stdout(&send);
    assert_eq!(send_j["ok"], json!(true));

    // 5. `interrupt` (`interrupt_agent`) interrupts active working turn on `peer`
    let intr = sb.run_cli(&["manage", "interrupt", "peer", "--json"]);
    assert!(
        intr.status.success(),
        "manage interrupt failed: stdout={} stderr={}",
        String::from_utf8_lossy(&intr.stdout),
        String::from_utf8_lossy(&intr.stderr)
    );

    // 6. `ask` (`ask_agent`) to idle `lead`
    let ask = sb.run_cli_with_stdin(
        &["manage", "ask", "lead", "-s", "op6-ask", "--json"],
        "Report Linux platform status",
    );
    assert!(
        ask.status.success(),
        "manage ask failed: {}",
        String::from_utf8_lossy(&ask.stderr)
    );
    let ask_j = parse_json_stdout(&ask);
    let ask_id = ask_j["data"]["id"].as_str().unwrap().to_string();

    // 7. `result` (`get_result`) queries the open ask by original ID
    let res = sb.run_cli(&["manage", "result", &ask_id, "--json"]);
    assert!(
        res.status.success(),
        "manage result failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let res_j = parse_json_stdout(&res);
    assert_eq!(res_j["data"]["id"], json!(ask_id));

    // 8. `start` (`start_agent`) independently launches Main Agent `worker`
    let start = sb.run_cli(&[
        "manage",
        "start",
        "--host",
        "herdr",
        "--session",
        "main",
        "--cwd",
        sb.project_dir.to_str().unwrap(),
        "--full-name",
        "worker",
        "--no-prompt",
        "claude",
        "--json",
    ]);
    assert!(
        start.status.success(),
        "manage start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&start.stdout),
        String::from_utf8_lossy(&start.stderr)
    );
    let start_j = parse_json_stdout(&start);
    let worker_instance_id = start_j["data"]["instance_id"]
        .as_str()
        .unwrap_or_else(|| panic!("start must return instance_id: {start_j}"))
        .to_string();

    // 9. `rename` (`rename_agent`) safely renames Main Agent preserving instance_id
    let rename = sb.run_cli(&["manage", "rename", "worker", "worker-v2", "--json"]);
    assert!(
        rename.status.success(),
        "manage rename failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rename.stdout),
        String::from_utf8_lossy(&rename.stderr)
    );
    let rename_j = parse_json_stdout(&rename);
    assert_eq!(
        rename_j["data"]["instance_id"],
        json!(worker_instance_id),
        "rename must preserve instance_id"
    );

    // 10. `tasks` (`list_tasks`) lists management tasks
    let tasks = sb.run_cli(&["manage", "tasks", "--json"]);
    assert!(
        tasks.status.success(),
        "manage tasks failed: {}",
        String::from_utf8_lossy(&tasks.stderr)
    );
    let tasks_j = parse_json_stdout(&tasks);
    assert!(!tasks_j["data"]["tasks"].as_array().unwrap().is_empty());

    // 11. `cancel` (`cancel_task`) cancels an unstarted queued task on busy `peer`
    sb.set_agent_status("w1:p2", "working");
    let q_send = sb.run_cli_with_stdin(
        &["manage", "send", "peer", "-s", "op11-cancel", "--json"],
        "Queued item to cancel before dispatch",
    );
    assert!(q_send.status.success());
    let q_id = parse_json_stdout(&q_send)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let cancel = sb.run_cli(&["manage", "cancel", &q_id, "--json"]);
    assert!(
        cancel.status.success(),
        "manage cancel failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cancel.stdout),
        String::from_utf8_lossy(&cancel.stderr)
    );

    // 12. `resolve-delivery` (`resolve_delivery`) resolves a `delivery_unknown` item cleanly
    sb.set_agent_status("w1:p2", "idle");
    fs::write(sb.mock_state.join("malformed_prompt_once_w1:p2"), "1").unwrap();
    let unk_send = sb.run_cli_with_stdin(
        &["manage", "send", "peer", "-s", "op12-unknown", "--json"],
        "Trigger delivery_unknown via malformed receipt",
    );
    let unk_j = parse_json_stdout(&unk_send);
    let unk_id = unk_j["data"]["id"]
        .as_str()
        .or_else(|| unk_j["error"]["data"]["id"].as_str())
        .expect("delivery_unknown response must carry message id")
        .to_string();
    let resolve = sb.run_cli(&[
        "manage",
        "resolve-delivery",
        &unk_id,
        "--action",
        "abandon",
        "--note",
        "linux-integration-verified",
        "--json",
    ]);
    assert!(
        resolve.status.success(),
        "manage resolve-delivery failed: stdout={} stderr={}",
        String::from_utf8_lossy(&resolve.stdout),
        String::from_utf8_lossy(&resolve.stderr)
    );

    // 13. `close` (`close_agent`) cleanly closes the idle Main Agent `worker-v2`
    let close = sb.run_cli(&["manage", "close", "worker-v2", "--json"]);
    assert!(
        close.status.success(),
        "manage close failed: stdout={} stderr={}",
        String::from_utf8_lossy(&close.stdout),
        String::from_utf8_lossy(&close.stderr)
    );

    let _ = sb.run_cli(&["daemon", "stop", "--json"]);
    let _ = daemon.wait();
}

#[test]
fn linux_desktop_install_plans_and_from_source_ref_pinning() {
    let sb = LinuxTestSandbox::new("pm50desk-");
    let before = snapshot_tree(&sb.home_dir);

    // 1. Per-client 4-desktop selection in zero-write `patmat install --dry-run --json`.
    for client in [
        "claude-desktop",
        "antigravity-desktop",
        "codex-desktop",
        "deepseek-desktop",
    ] {
        let out = sb.run_cli(&[
            "install",
            "--dry-run",
            "--no-login-autostart",
            "--desktop",
            client,
            "--json",
        ]);
        assert!(
            out.status.success(),
            "install --dry-run --desktop {client} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let j = parse_json_stdout(&out);
        assert_eq!(j["ok"], json!(true));
        let desktops = j["data"]["desktop_clients"]
            .as_array()
            .expect("desktop_clients list must be present");
        assert_eq!(desktops.len(), 4);
        let selected = desktops
            .iter()
            .find(|d| d["client_id"].as_str() == Some(client))
            .unwrap();
        assert_eq!(selected["selected"], json!(true));
        // None may falsely claim completed/ready without verified connectivity.
        assert_ne!(selected["status"].as_str(), Some("ready"));
    }
    assert_eq!(
        before,
        snapshot_tree(&sb.home_dir),
        "install --dry-run --desktop must perform zero writes"
    );

    // 2. `install.sh --from-source --dry-run --json` with `PATMAT_REF=v0.1.0` for BOTH Linux arches.
    let dest = sb._root.path().join("src-dest");
    for target in ["linux-x64", "linux-arm64"] {
        let out = Command::new("/bin/bash")
            .arg(repo_root().join("install.sh"))
            .args(["--from-source", "--dry-run", "--json"])
            .env("HOME", &sb.home_dir)
            .env("PATMAT_HOME", &dest)
            .env("PATMAT_TARGET", target)
            .env("PATMAT_REF", "v0.1.0")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "install.sh --from-source --dry-run for {target} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let j = parse_json_stdout(&out);
        assert_eq!(j["ok"], json!(true));
        assert_eq!(j["data"]["install_method"], json!("source"));
        assert_eq!(j["data"]["pinned_ref"], json!("v0.1.0"));
        assert!(
            !dest.exists(),
            "--from-source --dry-run must perform zero writes"
        );
    }
}
