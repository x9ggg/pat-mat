//! End-to-end macOS arm64 release bundle, `launchd` service integration, 4-desktop-client
//! selective setup, all-13 management CLI operations, continuous session, legacy upgrade,
//! ambiguous-origin local confirmation, upgrade preservation, uninstall pause/wait/proceed,
//! reinstall zero-old-delivery gate, and explicit purge integration tests (Issue #49).
//!
//! Strictly executes the ACTUAL packaged & installed macOS arm64 release bundle
//! (`scripts/package-macos-arm64.sh` -> `install.sh` -> `$PATMAT_HOME/scripts/patmat` ->
//! `$PATMAT_HOME/bin/patmat-rs`, with `PATMAT_BIN` UNSET!) inside an isolated temporary sandbox.
//! NEVER mutates real `~/Library/LaunchAgents`, real `~/.config`, real Desktop client configs, or
//! host user `launchd` (`gui/<uid>`).

#![cfg(all(target_os = "macos", feature = "test-support"))]

#[path = "common/desktop.rs"]
mod desktop_common;

use std::cell::RefCell;
use std::collections::HashSet;
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use patmat::desktop::antigravity::{BUNDLE_ID as AGY_BUNDLE_ID, TEAM_ID as AGY_TEAM_ID};
use patmat::desktop::claude::{
    DISCLAIMER_HELPER_RELATIVE_PATH, DISCLAIMER_HELPER_SIGNING_ID,
    EXPECTED_BUNDLE_ID as CLAUDE_BUNDLE_ID, EXPECTED_TEAM_ID as CLAUDE_TEAM_ID,
};
use patmat::desktop::codex::{CODEX_BUNDLE_ID, CODEX_TEAM_ID};
use patmat::desktop::{ProcessArgvRole, SigningPolicy, profile_for_client};
use serde_json::{Value, json};
use tempfile::TempDir;

const APPROVAL_MENU_SCREEN: &str = "\
Working on task...
Do you want to proceed?
  ❯ 1. Yes
    2. Yes, and don't ask again for this directory
    3. No, and tell Claude what to do differently (esc)
";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn write_exec(path: &Path, body: &str) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, body).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

fn parse_json_stdout(out: &Output) -> Value {
    let raw = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&raw).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}): status={:?}\nstdout:\n{raw}\nstderr:\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn wait_until(timeout: Duration, desc: &str, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        thread::sleep(Duration::from_millis(40));
    }
    panic!("timed out waiting for: {desc}");
}

fn is_pid_alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

/// Extract `<ProgramArguments><array><string>...</string>...</array>` values from a rendered plist.
fn extract_plist_program_args(plist_xml: &str) -> Vec<String> {
    let start = plist_xml
        .find("<key>ProgramArguments</key>")
        .expect("plist missing ProgramArguments key");
    let after = &plist_xml[start..];
    let arr_start = after.find("<array>").expect("missing <array>");
    let arr_end = after.find("</array>").expect("missing </array>");
    let inner = &after[arr_start..arr_end];
    let mut args = Vec::new();
    let mut rest = inner;
    while let Some(s) = rest.find("<string>") {
        let after_open = &rest[s + 8..];
        let e = after_open.find("</string>").expect("unclosed <string>");
        args.push(after_open[..e].to_string());
        rest = &after_open[e + 9..];
    }
    args
}

struct McpChild {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
}

impl McpChild {
    fn send_json(&mut self, msg: &Value) {
        let line = serde_json::to_string(msg).unwrap();
        let stdin = self.stdin.as_mut().expect("mcp stdin open");
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    fn read_json(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "MCP process closed stdout unexpectedly");
        serde_json::from_str(line.trim()).unwrap_or_else(|e| {
            panic!("invalid MCP JSON line ({e}): {line}");
        })
    }

    fn initialize(&mut self) -> Value {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "issue-49-test", "version": "0.1.0" }
            }
        }));
        let resp = self.read_json();
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }));
        resp
    }

    fn tools_list(&mut self, id: u64) -> Value {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/list",
            "params": {}
        }));
        self.read_json()
    }

    fn call_tool(&mut self, id: u64, name: &str, arguments: Value) -> Value {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }));
        self.read_json()
    }

    fn close_and_wait(&mut self) {
        let _ = self.stdin.take();
        let _ = self.child.wait();
    }
}

impl Drop for McpChild {
    fn drop(&mut self) {
        let _ = self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Real macOS PTY shell driver for testing continuous CLI management session binding through the
/// actual installed bundle launcher.
struct PtyPair {
    master_fd: libc::c_int,
    slave_fd: libc::c_int,
    tty_name: String,
}

impl PtyPair {
    fn open() -> Self {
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
        PtyPair {
            master_fd: master,
            slave_fd: slave,
            tty_name,
        }
    }

    fn spawn_shell(&self, sb: &MacosReleaseSandbox) -> PtyShell {
        let c_tty = std::ffi::CString::new(self.tty_name.as_str()).unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.env_clear();
        sb.apply_sandbox_envs(&mut cmd);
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
        let child = cmd.spawn().expect("spawn /bin/sh on PTY");
        let seq_dir = tempfile::Builder::new()
            .prefix("pm49pty-")
            .tempdir_in("/private/tmp")
            .unwrap();
        PtyShell {
            master_fd: self.master_fd,
            child,
            seq_dir,
            seq: 0,
        }
    }
}

impl Drop for PtyPair {
    fn drop(&mut self) {
        unsafe {
            if self.slave_fd >= 0 {
                libc::close(self.slave_fd);
            }
            if self.master_fd >= 0 {
                libc::close(self.master_fd);
            }
        }
    }
}

struct PtyShell {
    master_fd: libc::c_int,
    child: Child,
    seq_dir: TempDir,
    seq: u64,
}

impl PtyShell {
    fn run_sh(&mut self, script: &str) -> (i32, String, String) {
        self.seq += 1;
        let cmd_file = self.seq_dir.path().join(format!("c{}.sh", self.seq));
        let out_file = self.seq_dir.path().join(format!("o{}.txt", self.seq));
        let err_file = self.seq_dir.path().join(format!("e{}.txt", self.seq));
        let rc_file = self.seq_dir.path().join(format!("r{}.txt", self.seq));
        let done_file = self.seq_dir.path().join(format!("d{}.flag", self.seq));
        let body = format!(
            "{script} >'{}' 2>'{}'\nprintf '%d' \"$?\" >'{}'\n: >'{}'\n",
            out_file.display(),
            err_file.display(),
            rc_file.display(),
            done_file.display(),
        );
        fs::write(&cmd_file, body).unwrap();
        let line = format!(". '{}'\n", cmd_file.display());
        let bytes = line.as_bytes();
        let mut written = 0;
        while written < bytes.len() {
            let n = unsafe {
                libc::write(
                    self.master_fd,
                    bytes[written..].as_ptr().cast::<libc::c_void>(),
                    bytes.len() - written,
                )
            };
            assert!(n > 0, "write to PTY master failed");
            written += n as usize;
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        while !done_file.exists() {
            let mut pfd = libc::pollfd {
                fd: self.master_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&raw mut pfd, 1, 20) };
            if ready > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let mut trash = [0u8; 1024];
                unsafe {
                    let _ = libc::read(
                        self.master_fd,
                        trash.as_mut_ptr().cast::<libc::c_void>(),
                        trash.len(),
                    );
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for PTY command"
            );
        }
        let rc: i32 = fs::read_to_string(&rc_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap_or(-1);
        let stdout = fs::read_to_string(&out_file).unwrap_or_default();
        let stderr = fs::read_to_string(&err_file).unwrap_or_default();
        (rc, stdout, stderr)
    }
}

impl Drop for PtyShell {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct MacosReleaseSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    root_dir: PathBuf,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    config_dir: PathBuf,
    state_dir: PathBuf,
    service_dir: PathBuf,
    apps_dir: PathBuf,
    work_dir: PathBuf,
    install_dir: PathBuf,
    mock_state: PathBuf,
    socket_path: PathBuf,
    herdr_sock: PathBuf,
    launchctl_bin: PathBuf,
    launchctl_log: PathBuf,
    launchctl_state: PathBuf,
    daemon_child: RefCell<Option<Child>>,
}

impl MacosReleaseSandbox {
    fn new() -> Self {
        let root = TempDir::new().expect("create temp root");
        let sock_dir = tempfile::Builder::new()
            .prefix("pm49-")
            .tempdir_in("/private/tmp")
            .expect("create short socket dir in /private/tmp");
        fs::set_permissions(sock_dir.path(), Permissions::from_mode(0o700)).unwrap();

        let root_dir = root.path().to_path_buf();
        let bin_dir = root_dir.join("bin");
        let home_dir = root_dir.join("home");
        let config_dir = home_dir.join(".config/patmat");
        let state_dir = home_dir.join(".local/state/patmat");
        let service_dir = home_dir.join("Library/LaunchAgents");
        let apps_dir = root_dir.join("Applications");
        let work_dir = root_dir.join("work");
        let install_dir = root_dir.join("pat-mat-installed");
        let mock_state = root_dir.join("mock-state");
        let socket_path = sock_dir.path().join("d.sock");
        let herdr_sock = sock_dir.path().join("herdr-alpha.sock");
        let launchctl_bin = bin_dir.join("sandbox-launchctl");
        let launchctl_log = mock_state.join("launchctl.log");
        let launchctl_state = mock_state.join("launchctl.loaded");

        for d in [
            &bin_dir,
            &home_dir,
            &config_dir,
            &state_dir,
            &service_dir,
            &apps_dir,
            &work_dir,
            &mock_state,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&state_dir, Permissions::from_mode(0o700)).unwrap();
        fs::write(&herdr_sock, "").unwrap();

        let sb = MacosReleaseSandbox {
            _root: root,
            _sock_dir: sock_dir,
            root_dir,
            bin_dir,
            home_dir,
            config_dir,
            state_dir,
            service_dir,
            apps_dir,
            work_dir,
            install_dir,
            mock_state,
            socket_path,
            herdr_sock,
            launchctl_bin,
            launchctl_log,
            launchctl_state,
            daemon_child: RefCell::new(None),
        };
        sb.install_sandbox_launchctl();
        sb.install_mock_herdr();
        sb.install_dummy_cli("claude");
        sb.install_dummy_cli("codex");
        sb.seed_default_herdr_state();
        sb
    }

    fn compiled_patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    fn installed_launcher(&self) -> PathBuf {
        self.install_dir.join("scripts/patmat")
    }

    fn installed_bin(&self) -> PathBuf {
        self.install_dir.join("bin/patmat-rs")
    }

    fn plist_path(&self) -> PathBuf {
        self.service_dir.join("com.patmat.daemon.plist")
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
            "{}:{}:{jq_dir}:/usr/bin:/bin:/usr/sbin:/sbin",
            self.bin_dir.display(),
            self.home_dir.join(".local/bin").display()
        )
    }

    fn apply_sandbox_envs(&self, cmd: &mut Command) {
        cmd.env("PATH", self.path_env());
        cmd.env("HOME", &self.home_dir);
        cmd.env("MOCK_STATE", &self.mock_state);
        cmd.env("PATMAT_TEST_MODE", "1");
        cmd.env("PATMAT_STATE_DIR", &self.state_dir);
        cmd.env("PATMAT_INSTALL_STATE_DIR", &self.state_dir);
        cmd.env("PATMAT_CONFIG_DIR", &self.config_dir);
        cmd.env("PATMAT_SERVICE_DIR", &self.service_dir);
        cmd.env("PATMAT_SOCKET", &self.socket_path);
        cmd.env("PATMAT_LAUNCHCTL_BIN", &self.launchctl_bin);
        cmd.env("SANDBOX_LAUNCHCTL_LOG", &self.launchctl_log);
        cmd.env("SANDBOX_LAUNCHCTL_STATE", &self.launchctl_state);
        cmd.env("PATMAT_DESKTOP_PROBE_ROOT", &self.apps_dir);
        // Explicitly omit PATMAT_BIN so `$PATMAT_HOME/scripts/patmat` ALWAYS executes the packaged
        // `$PATMAT_HOME/bin/patmat-rs` binary inside the installed release bundle!
    }

    fn install_dummy_cli(&self, name: &str) {
        write_exec(&self.bin_dir.join(name), "#!/usr/bin/env bash\nexit 0\n");
    }

    fn install_sandbox_launchctl(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
log=${SANDBOX_LAUNCHCTL_LOG:?}
printf '%s\n' "$*" >>"$log"
case "${1:-}" in
  print)
    if [ -f "${SANDBOX_LAUNCHCTL_STATE:-/nonexistent}" ]; then
      printf 'state = waiting\n'
      exit 0
    fi
    exit 113
    ;;
  bootstrap)
    if [ -n "${SANDBOX_LAUNCHCTL_STATE:-}" ]; then
      printf 'loaded\n' >"$SANDBOX_LAUNCHCTL_STATE"
    fi
    exit 0
    ;;
  bootout)
    if [ -n "${SANDBOX_LAUNCHCTL_STATE:-}" ]; then
      rm -f "$SANDBOX_LAUNCHCTL_STATE"
    fi
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#;
        write_exec(&self.launchctl_bin, script);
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

case "${1:-}" in
  integration)
    if [ "${2:-}" = "status" ]; then
      printf 'claude: current (/mock)\n'
      exit 0
    fi
    printf '{"result":{"ok":true}}\n'
    ;;
  session)
    if [ "${2:-}" = "list" ] && [ -f "$state/sessions.json" ]; then
      cat "$state/sessions.json"
    fi
    ;;
  workspace)
    if [ "${2:-}" = "list" ]; then
      printf '{"result":{"workspaces":[{"workspace_id":"ws-alpha","focused":true}]}}\n'
    fi
    ;;
  pane)
    sub=${2:-}; shift 2
    case "$sub" in
      get)
        pane=$1
        printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"ws-alpha","tab_id":"t1"}}}\n' "$pane"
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
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(select(.pane_id != $p))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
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
        while [ $# -gt 0 ]; do
          case "$1" in
            --cwd) cwd=$2; shift 2 ;;
            --label | --workspace) shift 2 ;;
            *) shift ;;
          esac
        done
        seq=$(cat "$state/tab_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/tab_seq"
        tab_id="tab-new-${seq}"
        pane_id="w1:p$((20 + seq))"
        printf '%s\n' "$tab_id" >"$state/tab_for_${pane_id}"
        printf '%s\n' "$cwd" >"$state/cwd_for_${pane_id}"
        printf '%s\n' "$pane_id" >"$state/pane_for_${tab_id}"
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1},"root_pane":{"pane_id":"%s"}}}\n' "$tab_id" "$pane_id"
        ;;
      get)
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1}}}\n' "$1"
        ;;
      close)
        tab=$1
        printf 'tab:%s\n' "$tab" >>"$state/herdr_closes.log"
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
      start)
        name=$1; kind="claude"; pane=""; shift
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
        tab_id=$(cat "$state/tab_for_${pane}" 2>/dev/null || echo "tab-start-${seq}")
        cwd_val=$(cat "$state/cwd_for_${pane}" 2>/dev/null || echo "/tmp")
        sess_val="sess-${pane}-${name}-${seq}"
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg c "$cwd_val" --arg sv "$sess_val" \
          '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:$c, tab_id:$tab, terminal_id:("term_" + $p), state_change_seq:1, agent_session:{agent:$k, source:("herdr:" + $k), kind:"id", value:$sv}, tokens:{name:$n, short:$n, role:"started"}}]' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
        printf '{"result":{"ok":true}}\n'
        ;;
      rename)
        pane=$1; newname=$2
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$newname" \
          '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
        printf '{"result":{"ok":true}}\n'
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
        sfile="$state/screen_${target//:/_}.txt"
        if [ -f "$sfile" ]; then
          if [ -n "$read_lines" ]; then
            tail -n "$read_lines" "$sfile"
          else
            cat "$sfile"
          fi
        else
          printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
        fi
        ;;
      prompt)
        target=$1; text=$2
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        pane=$(jq -r --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0].pane_id // $t' "$state/agents.json")
        flag="$state/lost_ack_${pane//:/_}.flag"
        if [ -f "$flag" ]; then
          rm -f "$flag"
          jq -cn --arg pane "$pane" --arg text "$text" --argjson lost true '{pane:$pane, text:$text, lost_ack:$lost}' >>"$state/deliveries.jsonl"
          rmdir "$alock"
          printf '{"error":{"code":"agent_prompt_stalled","message":"ack lost after write"}}\n' >&2
          exit 1
        fi
        jq -cn --arg pane "$pane" --arg text "$text" --argjson lost false '{pane:$pane, text:$text, lost_ack:$lost}' >>"$state/deliveries.jsonl"
        tmp=$(mktemp)
        jq --arg p "$pane" \
          '.result.agents |= map(if .pane_id == $p then .state_change_seq = ((.state_change_seq // 1) + 1) | .agent_status = "working" else . end)' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
        printf '{"result":{"ok":true,"delivered":true,"agent_status":"working"}}\n'
        ;;
      send-keys)
        target=$1; shift
        keys_joined="$*"
        printf '%s %s\n' "$target" "$keys_joined" >>"$state/herdr_keys.log"
        norm=${target//:/_}
        if [ "$keys_joined" = "ctrl+c" ]; then
          alock="$state/agents.lock"
          while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
          tmp=$(mktemp)
          jq --arg p "$target" \
            '.result.agents |= map(if .pane_id == $p then .agent_status = "idle" | .state_change_seq = ((.state_change_seq // 1) + 1) else . end)' \
            "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
          rmdir "$alock"
          printf '{"result":{"ok":true}}\n'
          exit 0
        fi
        if [ -f "$state/screen_after_keys_${norm}.txt" ]; then
          cp "$state/screen_after_keys_${norm}.txt" "$state/screen_${norm}.txt"
          rm -f "$state/screen_after_keys_${norm}.txt"
        fi
        if [ -f "$state/status_after_keys_${norm}" ]; then
          st=$(cat "$state/status_after_keys_${norm}")
          alock="$state/agents.lock"
          while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
          tmp=$(mktemp)
          jq --arg p "$target" --arg st "$st" \
            '.result.agents |= map(if .pane_id == $p then .agent_status = $st | .state_change_seq = ((.state_change_seq // 1) + 1) else . end)' \
            "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
          rmdir "$alock"
          rm -f "$state/status_after_keys_${norm}"
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("herdr"), script);
    }

    fn seed_default_herdr_state(&self) {
        let sock = self.herdr_sock.to_string_lossy().into_owned();
        let work = self.work_dir.to_string_lossy().into_owned();
        fs::write(
            self.mock_state.join("sessions.json"),
            serde_json::to_string(&json!({
                "sessions": [
                    { "name": "alpha", "socket_path": sock, "running": true, "generation": "gen-alpha-1" }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            self.mock_state.join("agents.json"),
            serde_json::to_string_pretty(&json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p1",
                            "name": "web",
                            "agent": "claude",
                            "agent_status": "idle",
                            "cwd": work,
                            "tab_id": "tab-1",
                            "terminal_id": "term_w1_p1",
                            "state_change_seq": 1,
                            "agent_session": { "agent": "claude", "kind": "id", "source": "herdr:claude", "value": "sess-web-1" },
                            "tokens": { "name": "web", "short": "前端", "role": "Web Lead", "doing": "ui" }
                        },
                        {
                            "pane_id": "w1:p2",
                            "name": "db",
                            "agent": "codex",
                            "agent_status": "idle",
                            "cwd": work,
                            "tab_id": "tab-2",
                            "terminal_id": "term_w1_p2",
                            "state_change_seq": 1,
                            "agent_session": { "agent": "codex", "kind": "id", "source": "herdr:codex", "value": "sess-db-1" },
                            "tokens": { "name": "db", "short": "数据库", "role": "DB Lead", "doing": "schema" }
                        }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn set_agent_status(&self, pane_id: &str, status: &str) {
        let path = self.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == pane_id {
                a["agent_status"] = json!(status);
            }
        }
        fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    }

    fn set_screen(&self, pane_id: &str, content: &str) {
        let norm = pane_id.replace(':', "_");
        fs::write(self.mock_state.join(format!("screen_{norm}.txt")), content).unwrap();
    }

    fn set_after_keys(&self, pane_id: &str, screen: &str, status: &str) {
        let norm = pane_id.replace(':', "_");
        fs::write(
            self.mock_state
                .join(format!("screen_after_keys_{norm}.txt")),
            screen,
        )
        .unwrap();
        fs::write(
            self.mock_state.join(format!("status_after_keys_{norm}")),
            status,
        )
        .unwrap();
    }

    fn arm_lost_ack_once(&self, pane_id: &str) {
        let norm = pane_id.replace(':', "_");
        fs::write(self.mock_state.join(format!("lost_ack_{norm}.flag")), "1").unwrap();
    }

    fn deliveries(&self) -> Vec<Value> {
        let Ok(raw) = fs::read_to_string(self.mock_state.join("deliveries.jsonl")) else {
            return Vec::new();
        };
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect()
    }

    fn deliveries_for_pane(&self, pane_id: &str) -> Vec<Value> {
        self.deliveries()
            .into_iter()
            .filter(|d| d["pane"] == pane_id)
            .collect()
    }

    fn launchctl_log(&self) -> String {
        fs::read_to_string(&self.launchctl_log).unwrap_or_default()
    }

    fn clear_launchctl_log(&self) {
        let _ = fs::write(&self.launchctl_log, "");
    }

    fn set_auth_policy(&self, policy: Value) {
        fs::write(
            self.state_dir.join("test_auth_policy.json"),
            serde_json::to_string(&policy).unwrap(),
        )
        .unwrap();
    }

    fn set_sensitive_auth_policy(&self, policy: Value) {
        fs::write(
            self.state_dir.join("test_sensitive_auth_policy.json"),
            serde_json::to_string(&policy).unwrap(),
        )
        .unwrap();
    }

    fn set_origin_policy(&self, policy: Value) {
        fs::write(
            self.state_dir.join("test_origin_policy.json"),
            serde_json::to_string_pretty(&policy).unwrap(),
        )
        .unwrap();
    }

    fn set_isolation_overrides(&self, overrides: Value) {
        fs::write(
            self.state_dir.join("test_isolation_overrides.json"),
            serde_json::to_string_pretty(&overrides).unwrap(),
        )
        .unwrap();
    }

    fn clear_isolation_overrides(&self) {
        let _ = fs::remove_file(self.state_dir.join("test_isolation_overrides.json"));
    }

    fn create_mock_app(
        &self,
        app_name: &str,
        bundle_id: &str,
        team_id: &str,
        signing_policy: SigningPolicy,
    ) -> PathBuf {
        let app = self.apps_dir.join(format!("{app_name}.app"));
        let contents = app.join("Contents");
        let macos = contents.join("MacOS");
        fs::create_dir_all(&macos).unwrap();
        let dr = format!(
            "identifier \"{bundle_id}\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \"{team_id}\""
        );
        fs::write(
            contents.join("patmat-mock-bundle.json"),
            serde_json::to_string_pretty(&json!({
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
        write_exec(&macos.join(app_name), "#!/bin/sh\nexit 0\n");
        app
    }

    /// Package an ACTUAL macOS arm64 standalone release bundle into `dist_dir` using the repo's
    /// real `scripts/package-macos-arm64.sh`.
    fn package_bundle(&self, dist_dir: &Path, git_commit: &str) -> Value {
        let out = Command::new(repo_root().join("scripts/package-macos-arm64.sh"))
            .args([
                "--binary",
                self.compiled_patmat_bin().to_str().unwrap(),
                "--output-dir",
                dist_dir.to_str().unwrap(),
                "--version",
                env!("CARGO_PKG_VERSION"),
                "--git-commit",
                git_commit,
                "--json",
            ])
            .output()
            .expect("run scripts/package-macos-arm64.sh");
        assert!(
            out.status.success(),
            "package-macos-arm64.sh failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc = parse_json_stdout(&out);
        assert_eq!(doc["ok"], true);
        assert_eq!(doc["data"]["target"], "macos-arm64");
        assert_eq!(doc["data"]["verified"], true);
        doc
    }

    /// Install a packaged macOS arm64 bundle via the repo's real `install.sh` (default prebuilt
    /// release flow, `PATMAT_BIN` UNSET so the installed bundle binary executes).
    fn install_via_install_sh(&self, dist_dir: &Path, extra_args: &[&str]) -> Output {
        let mut cmd = Command::new(repo_root().join("install.sh"));
        cmd.args(extra_args);
        cmd.env_clear();
        self.apply_sandbox_envs(&mut cmd);
        cmd.env("PATMAT_HOME", &self.install_dir);
        cmd.env(
            "PATMAT_RELEASE_BASE_URL",
            format!("file://{}", dist_dir.display()),
        );
        cmd.env("PATMAT_RELEASE_VERSION", env!("CARGO_PKG_VERSION"));
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.output().expect("run install.sh")
    }

    /// Execute the ACTUAL installed `$PATMAT_HOME/scripts/patmat` launcher (`PATMAT_BIN` UNSET ->
    /// runs `$PATMAT_HOME/bin/patmat-rs`).
    fn run_installed(
        &self,
        args: &[&str],
        extra_envs: &[(&str, &str)],
        stdin_body: Option<&str>,
    ) -> Output {
        let mut cmd = Command::new(self.installed_launcher());
        cmd.args(args);
        cmd.env_clear();
        self.apply_sandbox_envs(&mut cmd);
        for &(k, v) in extra_envs {
            cmd.env(k, v);
        }
        if stdin_body.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn installed patmat launcher");
        if let Some(body) = stdin_body {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(body.as_bytes())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn run_herdr_installed(
        &self,
        pane_id: &str,
        args: &[&str],
        stdin_body: Option<&str>,
    ) -> Output {
        let sock = self.herdr_sock.to_string_lossy().into_owned();
        self.run_installed(
            args,
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", pane_id),
                ("HERDR_SOCKET_PATH", &sock),
            ],
            stdin_body,
        )
    }

    /// Spawn the ACTUAL installed `$PATMAT_HOME/bin/patmat-rs mcp --manage --client <id>`.
    fn spawn_installed_mcp(&self, client_id: &str) -> McpChild {
        let mut cmd = Command::new(self.installed_bin());
        cmd.args(["mcp", "--manage", "--client", client_id]);
        cmd.env_clear();
        self.apply_sandbox_envs(&mut cmd);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn installed patmat-rs mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        McpChild {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn spawn_plist_program_args(&self, program_args: &[String], login_session_id: &str) -> Child {
        let mut cmd = Command::new(&program_args[0]);
        cmd.args(&program_args[1..]);
        cmd.env_clear();
        self.apply_sandbox_envs(&mut cmd);
        cmd.env("PATMAT_LOGIN_SESSION_ID", login_session_id);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn().expect("spawn plist ProgramArguments")
    }

    fn start_daemon(&self) -> Value {
        let out = self.run_installed(&["daemon", "start", "--json"], &[], None);
        assert!(
            out.status.success(),
            "installed daemon start failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        parse_json_stdout(&out)
    }

    fn stop_daemon_gracefully(&self) {
        if self.installed_launcher().is_file() {
            let _ = self.run_installed(&["daemon", "stop", "--json"], &[], None);
        }
        if let Some(mut ch) = self.daemon_child.borrow_mut().take() {
            let _ = ch.wait();
        }
    }
}

impl Drop for MacosReleaseSandbox {
    fn drop(&mut self) {
        self.stop_daemon_gracefully();
    }
}

// ============================================================================
// AC1: Real macOS arm64 bundle packaging, launchd plist + sandbox launchctl,
// login auto-start, manual stop non-relaunch, re-login, concurrent single-
// instance, passive zero-wake diagnostics, and upgrade single-instance handoff
// ============================================================================
#[test]
fn ac1_macos_arm64_bundle_launchd_login_autostart_manual_stop_single_instance_and_upgrade_handoff()
{
    let sb = MacosReleaseSandbox::new();

    // 1. Package actual macOS arm64 bundle v1 via scripts/package-macos-arm64.sh & install via install.sh
    let dist_v1 = sb.root_dir.join("dist-v1");
    sb.package_bundle(&dist_v1, "arm64-v1");
    let inst_out = sb.install_via_install_sh(&dist_v1, &[]);
    assert!(
        inst_out.status.success(),
        "install.sh v1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&inst_out.stdout),
        String::from_utf8_lossy(&inst_out.stderr)
    );
    assert!(sb.installed_bin().is_file());
    assert!(sb.installed_launcher().is_file());

    // Verify installed launcher executes the packaged bundle binary directly (`PATMAT_BIN` unset).
    let ver_out = sb.run_installed(&["--version"], &[], None);
    assert!(ver_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver_out.stdout).trim(),
        format!("patmat {}", env!("CARGO_PKG_VERSION"))
    );

    // 2. Verify real macOS LaunchAgent plist via `/usr/bin/plutil -lint` & sandbox `launchctl` log
    let plist_path = sb.plist_path();
    assert!(plist_path.is_file(), "LaunchAgent plist must be installed");
    let plutil = Command::new("/usr/bin/plutil")
        .args(["-lint", plist_path.to_str().unwrap()])
        .output()
        .expect("run /usr/bin/plutil");
    assert!(
        plutil.status.success(),
        "plutil -lint failed: {}",
        String::from_utf8_lossy(&plutil.stderr)
    );
    let plist_xml = fs::read_to_string(&plist_path).unwrap();
    assert!(plist_xml.contains("<string>com.patmat.daemon</string>"));
    assert!(plist_xml.contains("<key>RunAtLoad</key>\n  <true/>"));
    assert!(plist_xml.contains("<key>SuccessfulExit</key>\n    <false/>"));
    assert!(!plist_xml.contains("<key>KeepAlive</key>\n  <true/>"));

    let llog = sb.launchctl_log();
    assert!(
        llog.contains("enable gui/"),
        "missing launchctl enable: {llog}"
    );
    assert!(
        llog.contains("bootstrap gui/"),
        "missing launchctl bootstrap: {llog}"
    );

    // 3. Toggle `--no-login-autostart` -> RunAtLoad=false + `launchctl disable` + passive check
    sb.clear_launchctl_log();
    let disable_out = sb.run_installed(&["install", "--no-login-autostart"], &[], None);
    assert!(disable_out.status.success());
    let disabled_xml = fs::read_to_string(&plist_path).unwrap();
    assert!(disabled_xml.contains("<key>RunAtLoad</key>\n  <false/>"));
    assert!(sb.launchctl_log().contains("disable gui/"));

    let st_disabled = sb.run_installed(&["daemon", "status", "--json"], &[], None);
    assert_eq!(st_disabled.status.code(), Some(4));
    let st_disabled_doc = parse_json_stdout(&st_disabled);
    assert_eq!(st_disabled_doc["data"]["state"], "stopped");
    assert_eq!(st_disabled_doc["data"]["login_item"]["manager"], "launchd");
    assert_eq!(st_disabled_doc["data"]["login_item"]["state"], "disabled");

    // Disabled RunAtLoad paired with an unrelated `<true/>` key must STILL report `disabled`,
    // and unrecognizable plist XML must report `degraded`.
    let disabled_with_extra_true = disabled_xml.replace(
        "<key>ProcessType</key>\n  <string>Background</string>",
        "<key>ProcessType</key>\n  <string>Background</string>\n  <key>AbandonProcessGroup</key>\n  <true/>",
    );
    fs::write(&plist_path, &disabled_with_extra_true).unwrap();
    let st_disabled_extra =
        parse_json_stdout(&sb.run_installed(&["daemon", "status", "--json"], &[], None));
    assert_eq!(st_disabled_extra["data"]["login_item"]["state"], "disabled");
    assert_eq!(st_disabled_extra["data"]["login_item"]["enabled"], false);

    fs::write(
        &plist_path,
        "<plist version=\"1.0\"><dict><key>Label</key><string>broken",
    )
    .unwrap();
    let st_corrupt =
        parse_json_stdout(&sb.run_installed(&["daemon", "status", "--json"], &[], None));
    assert_eq!(st_corrupt["data"]["login_item"]["state"], "degraded");
    assert_eq!(st_corrupt["data"]["login_item"]["enabled"], false);

    // Restore original unmodified disabled plist before re-enabling via `install`.
    fs::write(&plist_path, &disabled_xml).unwrap();

    // Re-enable login autostart
    sb.clear_launchctl_log();
    let reenable_out = sb.run_installed(&["install"], &[], None);
    assert!(reenable_out.status.success());
    let enabled_xml = fs::read_to_string(&plist_path).unwrap();
    assert!(enabled_xml.contains("<key>RunAtLoad</key>\n  <true/>"));

    // 4. Execute exact plist `ProgramArguments` (`bin/patmat-rs daemon run --login-autostart`)
    let prog_args = extract_plist_program_args(&enabled_xml);
    assert_eq!(prog_args.len(), 4);
    assert_eq!(&prog_args[1..], ["daemon", "run", "--login-autostart"]);
    let canonical_installed_bin = fs::canonicalize(sb.installed_bin()).unwrap();
    assert_eq!(PathBuf::from(&prog_args[0]), canonical_installed_bin);

    let login_child = sb.spawn_plist_program_args(&prog_args, "login-sess-A");
    *sb.daemon_child.borrow_mut() = Some(login_child);
    wait_until(
        Duration::from_secs(6),
        "login_autostart daemon ready",
        || {
            sb.run_installed(&["daemon", "status", "--json"], &[], None)
                .status
                .success()
        },
    );
    let st1 = parse_json_stdout(&sb.run_installed(&["daemon", "status", "--json"], &[], None));
    assert_eq!(st1["data"]["running"], true);
    assert_eq!(st1["data"]["start_mode"], "login_autostart");
    let gen1 = st1["data"]["generation"].as_u64().unwrap();

    // 5. Manual `patmat daemon stop` -> exits 0 (so `KeepAlive.SuccessfulExit=false` never relaunches)
    let stop_out = sb.run_installed(&["daemon", "stop", "--json"], &[], None);
    assert!(stop_out.status.success());
    if let Some(mut ch) = sb.daemon_child.borrow_mut().take() {
        let status = ch.wait().expect("wait login_autostart daemon exit");
        assert_eq!(
            status.code(),
            Some(0),
            "manual daemon stop MUST exit with code 0 for KeepAlive.SuccessfulExit=false"
        );
    }

    // Passive diagnostics MUST report paused/stopped with ZERO wake.
    let st_paused = sb.run_installed(&["daemon", "status", "--json"], &[], None);
    assert_eq!(st_paused.status.code(), Some(4));
    let st_paused_doc = parse_json_stdout(&st_paused);
    assert_eq!(st_paused_doc["data"]["running"], false);
    assert_eq!(st_paused_doc["data"]["paused_by_manual_stop"], true);

    let doc_passive =
        parse_json_stdout(&sb.run_installed(&["doctor", "--no-start", "--json"], &[], None));
    assert_eq!(doc_passive["ok"], true);
    assert_eq!(doc_passive["data"]["may_start_daemon"], false);
    assert!(
        !sb.run_installed(&["daemon", "status", "--json"], &[], None)
            .status
            .success(),
        "doctor --no-start must NEVER wake a stopped daemon"
    );

    // Re-running plist `ProgramArguments` inside the SAME login session MUST exit 0 WITHOUT starting!
    let mut same_sess = sb.spawn_plist_program_args(&prog_args, "login-sess-A");
    let same_exit = same_sess.wait().unwrap();
    assert_eq!(same_exit.code(), Some(0));
    assert!(
        !sb.run_installed(&["daemon", "status", "--json"], &[], None)
            .status
            .success(),
        "manual stop must suppress login-autostart relaunch in the same login session"
    );

    // Re-login with NEW login session ID -> plist `ProgramArguments` auto-starts cleanly!
    let relogin_child = sb.spawn_plist_program_args(&prog_args, "login-sess-B");
    *sb.daemon_child.borrow_mut() = Some(relogin_child);
    wait_until(Duration::from_secs(6), "re-login daemon ready", || {
        sb.run_installed(&["daemon", "status", "--json"], &[], None)
            .status
            .success()
    });
    let st2 = parse_json_stdout(&sb.run_installed(&["daemon", "status", "--json"], &[], None));
    assert_eq!(st2["data"]["running"], true);
    assert_eq!(st2["data"]["start_mode"], "login_autostart");
    assert!(st2["data"]["generation"].as_u64().unwrap() > gen1);

    // 6. Concurrent wake single-instance guarantee (6 simultaneous callers after stop)
    sb.stop_daemon_gracefully();
    let launcher = sb.installed_launcher();
    let path_env = sb.path_env();
    let home = sb.home_dir.clone();
    let mock_state = sb.mock_state.clone();
    let state_dir = sb.state_dir.clone();
    let config_dir = sb.config_dir.clone();
    let service_dir = sb.service_dir.clone();
    let socket = sb.socket_path.clone();
    let lbin = sb.launchctl_bin.clone();
    let llog_p = sb.launchctl_log.clone();
    let lstate_p = sb.launchctl_state.clone();
    let apps = sb.apps_dir.clone();

    let mut handles = Vec::new();
    for _ in 0..6 {
        let launcher = launcher.clone();
        let path_env = path_env.clone();
        let home = home.clone();
        let mock_state = mock_state.clone();
        let state_dir = state_dir.clone();
        let config_dir = config_dir.clone();
        let service_dir = service_dir.clone();
        let socket = socket.clone();
        let lbin = lbin.clone();
        let llog_p = llog_p.clone();
        let lstate_p = lstate_p.clone();
        let apps = apps.clone();
        handles.push(thread::spawn(move || {
            let mut cmd = Command::new(&launcher);
            cmd.args(["daemon", "start", "--json"]);
            cmd.env_clear();
            cmd.env("PATH", path_env);
            cmd.env("HOME", home);
            cmd.env("MOCK_STATE", mock_state);
            cmd.env("PATMAT_TEST_MODE", "1");
            cmd.env("PATMAT_STATE_DIR", &state_dir);
            cmd.env("PATMAT_INSTALL_STATE_DIR", &state_dir);
            cmd.env("PATMAT_CONFIG_DIR", config_dir);
            cmd.env("PATMAT_SERVICE_DIR", service_dir);
            cmd.env("PATMAT_SOCKET", socket);
            cmd.env("PATMAT_LAUNCHCTL_BIN", lbin);
            cmd.env("SANDBOX_LAUNCHCTL_LOG", llog_p);
            cmd.env("SANDBOX_LAUNCHCTL_STATE", lstate_p);
            cmd.env("PATMAT_DESKTOP_PROBE_ROOT", apps);
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let out = cmd.output().unwrap();
            assert!(
                out.status.success(),
                "concurrent daemon start failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            parse_json_stdout(&out)
        }));
    }
    let mut daemon_ids = HashSet::new();
    let mut pids = HashSet::new();
    for h in handles {
        let doc = h.join().unwrap();
        daemon_ids.insert(doc["data"]["daemon_id"].as_str().unwrap().to_string());
        pids.insert(doc["data"]["pid"].as_u64().unwrap());
    }
    assert_eq!(
        daemon_ids.len(),
        1,
        "concurrent wake must converge to 1 daemon_id"
    );
    assert_eq!(pids.len(), 1, "concurrent wake must converge to 1 pid");
    let pre_upgrade_pid = *pids.iter().next().unwrap() as u32;
    let pre_upgrade_doc =
        parse_json_stdout(&sb.run_installed(&["daemon", "status", "--json"], &[], None));
    let pre_upgrade_gen = pre_upgrade_doc["data"]["generation"].as_u64().unwrap();

    // 7. Upgrade bundle v1 -> v2 via install.sh + `patmat daemon restart` single-instance handoff
    let dist_v2 = sb.root_dir.join("dist-v2");
    sb.package_bundle(&dist_v2, "arm64-v2");
    let upg_out = sb.install_via_install_sh(&dist_v2, &[]);
    assert!(
        upg_out.status.success(),
        "install.sh v2 upgrade failed: {}",
        String::from_utf8_lossy(&upg_out.stderr)
    );
    let manifest_v2: Value = serde_json::from_str(
        &fs::read_to_string(sb.install_dir.join("bundle-manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest_v2["git_commit"], "arm64-v2");

    let restart_out = sb.run_installed(&["daemon", "restart", "--json"], &[], None);
    assert!(
        restart_out.status.success(),
        "daemon restart failed: {}",
        String::from_utf8_lossy(&restart_out.stderr)
    );
    let post_doc = parse_json_stdout(&sb.run_installed(&["daemon", "status", "--json"], &[], None));
    assert_eq!(post_doc["data"]["running"], true);
    assert!(post_doc["data"]["generation"].as_u64().unwrap() > pre_upgrade_gen);
    let post_pid = post_doc["data"]["pid"].as_u64().unwrap() as u32;
    assert_ne!(post_pid, pre_upgrade_pid);
    wait_until(
        Duration::from_secs(5),
        "old daemon pid exited after handoff",
        || !is_pid_alive(pre_upgrade_pid),
    );
}

// ============================================================================
// AC2: 4-desktop-client selective setup & wiring in installer/plan:
// Antigravity, Codex, Claude, DeepSeek Harness — auth cancel negative,
// backup-and-merge for Claude, isolation-proof gate for Antigravity & Codex,
// in-app guidance only for DeepSeek, symlink & unrelated key preservation,
// zero credentials in configs, pending status until verified connected.
// ============================================================================
#[test]
fn ac2_four_desktop_clients_selective_auth_isolation_and_config_protection() {
    let sb = MacosReleaseSandbox::new();

    // 1. Seed all 4 mock macOS desktop .app bundles and symlinked desktop configs BEFORE running
    //    `install.sh` so BOTH initial install (`[mcp_servers.patmat]`) AND `--desktop` preserve
    //    every symlink, comment, and unrelated entry!
    let claude_app = sb.create_mock_app(
        "Claude",
        CLAUDE_BUNDLE_ID,
        CLAUDE_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let _agy_app = sb.create_mock_app(
        "Antigravity",
        AGY_BUNDLE_ID,
        AGY_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let _codex_app = sb.create_mock_app(
        "ChatGPT",
        CODEX_BUNDLE_ID,
        CODEX_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let ds_ident = profile_for_client("deepseek-desktop")
        .unwrap()
        .expected_identity();
    let _ds_app = sb.create_mock_app(
        "DeepSeek Harness",
        ds_ident.bundle_id,
        ds_ident.team_id,
        ds_ident.signing_policy,
    );

    let real_cfg_dir = sb.root_dir.join("real-desktop-configs");
    fs::create_dir_all(&real_cfg_dir).unwrap();

    // Claude dedicated config (via symlink)
    let claude_real = real_cfg_dir.join("claude_real.json");
    let claude_orig = serde_json::to_string_pretty(&json!({
        "theme": "dark",
        "mcpServers": {
            "user-existing": { "command": "/usr/bin/true", "args": ["--keep"] }
        }
    }))
    .unwrap();
    fs::write(&claude_real, &claude_orig).unwrap();
    let claude_link = sb
        .home_dir
        .join("Library/Application Support/Claude/claude_desktop_config.json");
    fs::create_dir_all(claude_link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&claude_real, &claude_link).unwrap();

    // Antigravity shared config (`~/.gemini/antigravity/mcp_config.json` -> `~/.gemini/config/mcp_config.json`)
    let agy_shared = sb.home_dir.join(".gemini/config/mcp_config.json");
    fs::create_dir_all(agy_shared.parent().unwrap()).unwrap();
    let agy_orig = serde_json::to_string_pretty(&json!({
        "mcpServers": {
            "agy-cli-tool": { "command": "/usr/bin/true", "args": [] }
        }
    }))
    .unwrap();
    fs::write(&agy_shared, &agy_orig).unwrap();
    let agy_link = sb.home_dir.join(".gemini/antigravity/mcp_config.json");
    fs::create_dir_all(agy_link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&agy_shared, &agy_link).unwrap();

    // Codex shared config (`~/.codex/config.toml` -> symlink with comment & unrelated table)
    let codex_real = real_cfg_dir.join("codex_real.toml");
    let codex_orig = "\
# user comment preserved
model = \"gpt-5\"

[mcp_servers.other]
command = \"/usr/bin/true\"
args = [\"--keep\"]
";
    fs::write(&codex_real, codex_orig).unwrap();
    let codex_link = sb.home_dir.join(".codex/config.toml");
    fs::create_dir_all(codex_link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&codex_real, &codex_link).unwrap();

    // DeepSeek internal config sentinel (MUST NEVER be modified!)
    let ds_patch = sb.home_dir.join(".dsh/profiles/desktop/cordis.patch.yml");
    fs::create_dir_all(ds_patch.parent().unwrap()).unwrap();
    let ds_sentinel = "sentinel: do-not-mutate-deepseek-internal-config\n";
    fs::write(&ds_patch, ds_sentinel).unwrap();

    // 2. Package & install the macOS arm64 bundle via install.sh and start daemon
    let dist = sb.root_dir.join("dist");
    sb.package_bundle(&dist, "arm64-ac2");
    let inst = sb.install_via_install_sh(&dist, &[]);
    assert!(
        inst.status.success(),
        "install.sh failed: stdout={} stderr={}",
        String::from_utf8_lossy(&inst.stdout),
        String::from_utf8_lossy(&inst.stderr)
    );
    sb.start_daemon();

    // Allow mock bundles ONLY (NO pre-allowed desktop chains yet so live ordinary-CLI isolation probe
    // proves ordinary CLI receives `tools/list == []` and `auth_denied`!).
    sb.set_origin_policy(json!({ "allow_mock_bundles": true, "chains": {} }));

    // 3. Auth cancel negative: `deny` leaves claude-desktop unpaired, zero credentials, config untouched
    sb.set_auth_policy(json!({ "mode": "deny" }));
    let denied_inst = sb.run_installed(
        &["install", "--desktop", "claude-desktop", "--json"],
        &[],
        None,
    );
    assert!(denied_inst.status.success());
    let denied_doc = parse_json_stdout(&denied_inst);
    let claude_denied = denied_doc["data"]["plan"]["desktop_clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "claude-desktop")
        .unwrap();
    assert_eq!(claude_denied["status"], "pending_auth");
    assert_eq!(claude_denied["pairing_state"], "not_paired");
    assert!(
        !sb.state_dir
            .join("credentials/claude-desktop.token")
            .exists()
    );
    assert_eq!(fs::read_to_string(&claude_real).unwrap(), claude_orig);

    // 4. Approve auth and verify each of the 4 desktop clients selectively!
    sb.set_auth_policy(json!({ "mode": "approve" }));

    // 4a. Claude Desktop: backup-then-merge dedicated config, symlink & unrelated entries preserved
    let claude_inst = parse_json_stdout(&sb.run_installed(
        &["install", "--desktop", "claude-desktop", "--json"],
        &[],
        None,
    ));
    let claude_entry = claude_inst["data"]["plan"]["desktop_clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "claude-desktop")
        .unwrap();
    assert_eq!(claude_entry["status"], "pending_verification");
    assert_eq!(claude_entry["pairing_state"], "paired");
    assert_eq!(claude_entry["credentials_written_to_config"], false);
    assert!(
        !claude_inst["data"]["backups"]
            .as_array()
            .unwrap()
            .is_empty(),
        "backup must be created before merging Claude config"
    );
    assert!(
        fs::symlink_metadata(&claude_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let claude_raw = fs::read_to_string(&claude_real).unwrap();
    let claude_cfg: Value = serde_json::from_str(&claude_raw).unwrap();
    assert_eq!(claude_cfg["theme"], "dark");
    assert_eq!(
        claude_cfg["mcpServers"]["user-existing"]["command"],
        "/usr/bin/true"
    );
    assert_eq!(
        claude_cfg["mcpServers"]["patmat-manage"]["args"],
        json!(["mcp", "--manage", "--client", "claude-desktop"])
    );
    let claude_token = fs::read_to_string(sb.state_dir.join("credentials/claude-desktop.token"))
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(claude_token.len(), 64);
    assert!(!claude_raw.contains(&claude_token));
    assert!(!claude_raw.to_ascii_lowercase().contains("token"));

    // 4b. Antigravity Desktop: MUST block when isolation proof fails, then merge once proven!
    sb.set_isolation_overrides(json!({
        "antigravity-desktop": { "state": "failed", "reason": "simulated ordinary CLI escalation" }
    }));
    let agy_blocked = parse_json_stdout(&sb.run_installed(
        &["install", "--desktop", "antigravity-desktop", "--json"],
        &[],
        None,
    ));
    let agy_b_entry = agy_blocked["data"]["plan"]["desktop_clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "antigravity-desktop")
        .unwrap();
    assert_eq!(agy_b_entry["status"], "blocked_needs_isolation_proof");
    assert_eq!(agy_b_entry["shared_cli_isolation_proven"], false);
    assert_eq!(
        fs::read_to_string(&agy_shared).unwrap(),
        agy_orig,
        "blocked Antigravity shared config MUST remain untouched"
    );

    sb.clear_isolation_overrides();
    let agy_ok = parse_json_stdout(&sb.run_installed(
        &["install", "--desktop", "antigravity-desktop", "--json"],
        &[],
        None,
    ));
    let agy_entry = agy_ok["data"]["plan"]["desktop_clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "antigravity-desktop")
        .unwrap();
    assert_eq!(agy_entry["status"], "pending_verification");
    assert_eq!(agy_entry["shared_cli_isolation_proven"], true);
    assert!(!agy_ok["data"]["backups"].as_array().unwrap().is_empty());
    assert!(
        fs::symlink_metadata(&agy_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let agy_raw = fs::read_to_string(&agy_shared).unwrap();
    let agy_cfg: Value = serde_json::from_str(&agy_raw).unwrap();
    assert_eq!(
        agy_cfg["mcpServers"]["agy-cli-tool"]["command"],
        "/usr/bin/true"
    );
    assert_eq!(
        agy_cfg["mcpServers"]["patmat-manage"]["args"],
        json!(["mcp", "--manage", "--client", "antigravity-desktop"])
    );
    assert!(!agy_raw.to_ascii_lowercase().contains("token"));

    // 4c. Codex Desktop: MUST block when isolation proof fails, then merge once proven!
    sb.set_isolation_overrides(json!({
        "codex-desktop": { "state": "unproven", "reason": "proof missing" }
    }));
    let codex_blocked = parse_json_stdout(&sb.run_installed(
        &["install", "--desktop", "codex-desktop", "--json"],
        &[],
        None,
    ));
    let codex_b_entry = codex_blocked["data"]["plan"]["desktop_clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "codex-desktop")
        .unwrap();
    assert_eq!(codex_b_entry["status"], "blocked_needs_isolation_proof");
    assert!(
        !fs::read_to_string(&codex_real)
            .unwrap()
            .contains("patmat-manage")
    );

    sb.clear_isolation_overrides();
    let codex_ok = parse_json_stdout(&sb.run_installed(
        &["install", "--desktop", "codex-desktop", "--json"],
        &[],
        None,
    ));
    let codex_entry = codex_ok["data"]["plan"]["desktop_clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "codex-desktop")
        .unwrap();
    assert_eq!(codex_entry["status"], "pending_verification");
    assert_eq!(codex_entry["shared_cli_isolation_proven"], true);
    assert!(!codex_ok["data"]["backups"].as_array().unwrap().is_empty());
    assert!(
        fs::symlink_metadata(&codex_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let codex_raw = fs::read_to_string(&codex_real).unwrap();
    assert!(codex_raw.contains("# user comment preserved"));
    assert!(codex_raw.contains("model = \"gpt-5\""));
    assert!(codex_raw.contains("[mcp_servers.other]"));
    assert!(codex_raw.contains("[mcp_servers.patmat]"));
    assert!(codex_raw.contains("[mcp_servers.patmat-manage]"));
    assert!(!codex_raw.to_ascii_lowercase().contains("token"));

    // 4d. DeepSeek Harness Desktop: in-app Connectors guidance ONLY, internal config byte-for-byte untouched!
    let ds_ok = parse_json_stdout(&sb.run_installed(
        &["install", "--desktop", "deepseek-desktop", "--json"],
        &[],
        None,
    ));
    let ds_entry = ds_ok["data"]["plan"]["desktop_clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "deepseek-desktop")
        .unwrap();
    assert_eq!(ds_entry["status"], "guided_in_app");
    assert_eq!(ds_entry["pairing_state"], "paired");
    assert_eq!(fs::read_to_string(&ds_patch).unwrap(), ds_sentinel);

    // 5. Pending until verified connected: BEFORE any live desktop MCP connection, ALL 4 clients
    //    MUST report `complete == false` in `patmat manage desktop-plan --json`.
    let dp_before = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "desktop-plan",
            "--home",
            sb.home_dir.to_str().unwrap(),
            "--applications-dir",
            sb.apps_dir.to_str().unwrap(),
            "--json",
        ],
        &[],
        None,
    ));
    let clients_before = dp_before["data"]["clients"].as_array().unwrap();
    assert_eq!(clients_before.len(), 4);
    for c in clients_before {
        assert_eq!(
            c["complete"], false,
            "client {} must remain incomplete before live connection verification: {c}",
            c["client_id"]
        );
    }

    // 6. Connect verified `claude-desktop` through the installed bundle binary -> ONLY `claude-desktop`
    //    transitions to `complete == true`!
    let canonical_claude = fs::canonicalize(&claude_app).unwrap();
    let disclaimer = desktop_common::mock_process_node_with_role(
        0,
        0,
        0,
        canonical_claude.join(DISCLAIMER_HELPER_RELATIVE_PATH),
        true,
        desktop_common::mock_signed_sig(
            DISCLAIMER_HELPER_SIGNING_ID,
            CLAUDE_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
        Some(ProcessArgvRole::ClaudeDisclaimerMcp),
    );
    let claude_chain = desktop_common::mock_helper_launch_chain(
        &canonical_claude,
        CLAUDE_BUNDLE_ID,
        CLAUDE_TEAM_ID,
        vec![disclaimer],
        &sb.installed_bin(),
    );
    sb.set_origin_policy(json!({
        "allow_mock_bundles": true,
        "chains": {
            "claude-desktop": claude_chain
        }
    }));

    let mut mcp = sb.spawn_installed_mcp("claude-desktop");
    mcp.initialize();
    let tools_resp = mcp.tools_list(2);
    assert_eq!(
        tools_resp["result"]["tools"].as_array().unwrap().len(),
        13,
        "full-scope paired claude-desktop must expose all 13 management tools"
    );
    let list_resp = mcp.call_tool(3, "list_agents", json!({}));
    assert_eq!(list_resp["result"]["isError"], false);

    let dp_after = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "desktop-plan",
            "--home",
            sb.home_dir.to_str().unwrap(),
            "--applications-dir",
            sb.apps_dir.to_str().unwrap(),
            "--json",
        ],
        &[],
        None,
    ));
    for c in dp_after["data"]["clients"].as_array().unwrap() {
        if c["client_id"] == "claude-desktop" {
            assert_eq!(
                c["complete"], true,
                "verified claude-desktop must be complete: {c}"
            );
        } else {
            assert_eq!(
                c["complete"], false,
                "unconnected {} must stay incomplete: {c}",
                c["client_id"]
            );
        }
    }
    mcp.close_and_wait();
}

// ============================================================================
// AC3: Real installed macOS arm64 bundle end-to-end across ALL 13 explicit
// management CLI ops, continuous PTY session mode (no-inherit), per-op auth &
// cancel negatives, legacy 3-tool pairing + per-client upgrade, and ambiguous-
// origin (`deepseek-desktop`) independent local confirmation!
// ============================================================================
#[test]
fn ac3_installed_bundle_all_13_management_cli_ops_session_legacy_upgrade_and_ambiguous_origin() {
    let sb = MacosReleaseSandbox::new();
    let dist = sb.root_dir.join("dist");
    sb.package_bundle(&dist, "arm64-ac3");
    assert!(sb.install_via_install_sh(&dist, &[]).status.success());
    sb.start_daemon();

    // 0. Per-op auth cancel negative + `--yes` forbidden (exit 2)
    let yes_rej = sb.run_installed(&["manage", "who", "--yes", "--json"], &[], None);
    assert_eq!(
        yes_rej.status.code(),
        Some(2),
        "--yes bypass must be rejected with exit 2"
    );

    sb.set_auth_policy(json!({ "mode": "deny" }));
    let delivs_before = sb.deliveries().len();
    let denied_send = sb.run_installed(
        &["manage", "send", "herdr/alpha/web@w1:p1", "--json"],
        &[],
        Some("should not deliver"),
    );
    assert_eq!(
        denied_send.status.code(),
        Some(9),
        "auth cancel must exit 9 (auth_denied)"
    );
    assert_eq!(
        parse_json_stdout(&denied_send)["error"]["code"],
        "auth_denied"
    );
    assert_eq!(
        sb.deliveries().len(),
        delivs_before,
        "auth cancel must cause ZERO side effects"
    );

    sb.set_auth_policy(json!({ "mode": "approve" }));

    // 1. list_agents (`manage who`)
    let who = parse_json_stdout(&sb.run_installed(&["manage", "who", "--json"], &[], None));
    assert_eq!(who["ok"], true);
    let sessions = who["data"]["sessions"].as_array().unwrap();
    assert!(!sessions.is_empty());

    // 2. start_agent (`manage start`)
    let started = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "start",
            "--host",
            "herdr",
            "--session",
            "alpha",
            "--cwd",
            sb.work_dir.to_str().unwrap(),
            "claude",
            "--full-name",
            "lead",
            "--no-prompt",
            "--json",
        ],
        &[],
        None,
    ));
    assert_eq!(started["ok"], true, "manage start failed: {started}");
    let lead_pane = started["data"]["pane_id"].as_str().unwrap().to_string();
    let lead_addr = format!("herdr/alpha/lead@{lead_pane}");

    // 3. rename_agent (`manage rename`)
    let renamed = parse_json_stdout(&sb.run_installed(
        &["manage", "rename", &lead_addr, "lead-v2", "--json"],
        &[],
        None,
    ));
    assert_eq!(renamed["ok"], true, "manage rename failed: {renamed}");
    let lead_v2_addr = format!("herdr/alpha/lead-v2@{lead_pane}");

    // 4. send_message (`manage send`)
    let sent = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "send",
            "herdr/alpha/web@w1:p1",
            "-s",
            "smoke send",
            "--json",
        ],
        &[],
        Some("Please audit endpoint latency"),
    ));
    assert_eq!(sent["ok"], true, "manage send failed: {sent}");

    // 5. ask_agent (`manage ask`) + peer reply via installed launcher
    let asked = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "ask",
            "herdr/alpha/db@w1:p2",
            "-s",
            "index check",
            "--json",
        ],
        &[],
        Some("Confirm orders_v2 index"),
    ));
    assert_eq!(asked["ok"], true, "manage ask failed: {asked}");
    let ask_id = asked["data"]["id"].as_str().unwrap().to_string();

    let rep_out = sb.run_herdr_installed(
        "w1:p2",
        &["reply", &ask_id, "--json"],
        Some("orders_v2 index verified"),
    );
    assert!(
        rep_out.status.success(),
        "peer reply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_out.stdout),
        String::from_utf8_lossy(&rep_out.stderr)
    );

    // 6. get_result (`manage result`)
    let res =
        parse_json_stdout(&sb.run_installed(&["manage", "result", &ask_id, "--json"], &[], None));
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["answer"], "answered");
    assert_eq!(res["data"]["reply"]["body"], "orders_v2 index verified");

    // 7. list_tasks (`manage tasks`)
    let tasks = parse_json_stdout(&sb.run_installed(&["manage", "tasks", "--json"], &[], None));
    assert_eq!(tasks["ok"], true);
    assert!(
        tasks["data"]["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == ask_id)
    );

    // 8. peek_agent (`manage peek`) on recognized blocking approval dialog -> gets prompt_id
    sb.set_agent_status("w1:p1", "blocked");
    sb.set_screen("w1:p1", APPROVAL_MENU_SCREEN);
    sb.set_after_keys("w1:p1", "Approved and continuing work...\n", "working");
    let peek = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "peek",
            "herdr/alpha/web@w1:p1",
            "--lines",
            "20",
            "--json",
        ],
        &[],
        None,
    ));
    assert_eq!(peek["ok"], true, "manage peek failed: {peek}");
    let prompt_id = peek["data"]["blocking"]["prompt_id"]
        .as_str()
        .expect("peek must issue one-shot prompt_id")
        .to_string();

    // 9. answer_dialog (`manage answer`) with one-shot prompt_id & structured choice `1`
    let ans = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "answer",
            "herdr/alpha/web@w1:p1",
            "--prompt-id",
            &prompt_id,
            "--choice",
            "1",
            "--json",
        ],
        &[],
        None,
    ));
    assert_eq!(ans["ok"], true, "manage answer failed: {ans}");

    // 10. cancel_task (`manage cancel`) — BOTH positive (queued) AND negative (already started)!
    // w1:p1 is currently working -> enqueue a new ask behind it so it stays `queued`.
    let queued_ask = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "ask",
            "herdr/alpha/web@w1:p1",
            "-s",
            "queued cancel",
            "--json",
        ],
        &[],
        Some("Queued task to cancel before delivery"),
    ));
    assert_eq!(queued_ask["ok"], true);
    assert_eq!(queued_ask["data"]["delivery"], "queued");
    let queued_id = queued_ask["data"]["id"].as_str().unwrap().to_string();

    let cancel_ok = parse_json_stdout(&sb.run_installed(
        &["manage", "cancel", &queued_id, "--json"],
        &[],
        None,
    ));
    assert_eq!(
        cancel_ok["ok"], true,
        "cancel queued task must succeed: {cancel_ok}"
    );

    // Cancel negative: cancelling already-started/answered task fails cleanly (`cannot_cancel`)!
    let cancel_neg = sb.run_installed(&["manage", "cancel", &ask_id, "--json"], &[], None);
    assert!(!cancel_neg.status.success());
    assert_eq!(
        parse_json_stdout(&cancel_neg)["error"]["code"],
        "cannot_cancel"
    );

    // 11. interrupt_agent (`manage interrupt`) on working w1:p1 -> transitions cleanly to idle
    let intr = parse_json_stdout(&sb.run_installed(
        &["manage", "interrupt", "herdr/alpha/web@w1:p1", "--json"],
        &[],
        None,
    ));
    assert_eq!(intr["ok"], true, "manage interrupt failed: {intr}");

    // 12. resolve_delivery (`manage resolve-delivery`) on a real `delivery_unknown` item
    sb.set_agent_status("w1:p2", "idle");
    sb.arm_lost_ack_once("w1:p2");
    let unk_send = sb.run_installed(
        &[
            "manage",
            "send",
            "herdr/alpha/db@w1:p2",
            "-s",
            "lost ack",
            "--json",
        ],
        &[],
        Some("Task encountering lost ack"),
    );
    let unk_doc = parse_json_stdout(&unk_send);
    let unk_id = unk_doc["data"]["id"]
        .as_str()
        .or_else(|| unk_doc["error"]["request_id"].as_str())
        .expect("delivery_unknown must carry request_id")
        .to_string();

    let resolved = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "resolve-delivery",
            &unk_id,
            "--action",
            "abandon",
            "--note",
            "verified in issue-49 E2E",
            "--json",
        ],
        &[],
        None,
    ));
    assert_eq!(resolved["ok"], true, "resolve-delivery failed: {resolved}");

    // 13. close_agent (`manage close`) — busy preview refusal + `--force --confirm-snapshot` AND idle close
    sb.set_agent_status(&lead_pane, "working");
    let close_refused = sb.run_installed(&["manage", "close", &lead_v2_addr, "--json"], &[], None);
    assert!(!close_refused.status.success());
    let close_refused_doc = parse_json_stdout(&close_refused);
    assert_eq!(close_refused_doc["error"]["code"], "operation_conflict");
    let snap_id = close_refused_doc["data"]["confirm_snapshot_id"]
        .as_str()
        .expect("busy close refusal must emit confirm_snapshot_id")
        .to_string();

    let close_forced = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "close",
            &lead_v2_addr,
            "--force",
            "--confirm-snapshot",
            &snap_id,
            "--json",
        ],
        &[],
        None,
    ));
    assert_eq!(
        close_forced["ok"], true,
        "confirmed forced close failed: {close_forced}"
    );

    // Also verify direct safe idle close on w1:p1
    sb.set_agent_status("w1:p1", "idle");
    sb.set_screen(
        "w1:p1",
        "\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n",
    );
    let close_idle = parse_json_stdout(&sb.run_installed(
        &["manage", "close", "herdr/alpha/web@w1:p1", "--json"],
        &[],
        None,
    ));
    assert_eq!(
        close_idle["ok"], true,
        "direct idle close failed: {close_idle}"
    );

    // 14. Continuous CLI management session mode via real macOS PTY (no-inherit!)
    let pty = PtyPair::open();
    let mut shell = pty.spawn_shell(&sb);
    let launcher_str = sb.installed_launcher().to_string_lossy().into_owned();
    let (rc_start, out_start, err_start) =
        shell.run_sh(&format!("'{launcher_str}' manage session start --json"));
    assert_eq!(
        rc_start, 0,
        "PTY session start failed: {out_start} {err_start}"
    );

    // Flip per-op auth to DENY: bound PTY shell still executes `manage who` & `session status`
    // without re-auth, while an external process is REJECTED (non-inheritance)!
    sb.set_auth_policy(json!({ "mode": "deny" }));
    let (rc_who, out_who, err_who) = shell.run_sh(&format!("'{launcher_str}' manage who --json"));
    assert_eq!(
        rc_who, 0,
        "active PTY session must authorize who: {out_who} {err_who}"
    );
    let (rc_st, out_st, _) =
        shell.run_sh(&format!("'{launcher_str}' manage session status --json"));
    assert_eq!(rc_st, 0);
    let st_sess: Value = serde_json::from_str(&out_st).unwrap();
    assert_eq!(st_sess["data"]["active"], true);

    let ext_who = sb.run_installed(&["manage", "who", "--json"], &[], None);
    assert_eq!(
        ext_who.status.code(),
        Some(9),
        "separate process must NOT inherit PTY management session"
    );

    let (rc_stop, _, _) = shell.run_sh(&format!("'{launcher_str}' manage session stop --json"));
    assert_eq!(rc_stop, 0);
    let (rc_after_stop, _, _) = shell.run_sh(&format!("'{launcher_str}' manage who --json"));
    assert_eq!(
        rc_after_stop, 9,
        "after session stop, PTY shell must require auth again"
    );

    // 15. Legacy 3-tool pairing + per-client upgrade + ambiguous-origin (`deepseek-desktop`)
    //     independent local confirmation (cancel = zero side effects; approve = succeeds)!
    sb.set_auth_policy(json!({ "mode": "approve" }));
    let claude_app = sb.create_mock_app(
        "Claude",
        CLAUDE_BUNDLE_ID,
        CLAUDE_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let ds_ident = profile_for_client("deepseek-desktop")
        .unwrap()
        .expected_identity();
    let ds_app = sb.create_mock_app(
        "DeepSeek Harness",
        ds_ident.bundle_id,
        ds_ident.team_id,
        ds_ident.signing_policy,
    );
    let canonical_claude = fs::canonicalize(&claude_app).unwrap();
    let disclaimer = desktop_common::mock_process_node_with_role(
        0,
        0,
        0,
        canonical_claude.join(DISCLAIMER_HELPER_RELATIVE_PATH),
        true,
        desktop_common::mock_signed_sig(
            DISCLAIMER_HELPER_SIGNING_ID,
            CLAUDE_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
        Some(ProcessArgvRole::ClaudeDisclaimerMcp),
    );
    let claude_chain = desktop_common::mock_helper_launch_chain(
        &canonical_claude,
        CLAUDE_BUNDLE_ID,
        CLAUDE_TEAM_ID,
        vec![disclaimer],
        &sb.installed_bin(),
    );
    let canonical_ds = fs::canonicalize(&ds_app).unwrap();
    let ds_chain = desktop_common::mock_direct_launch_chain(
        &canonical_ds,
        ds_ident.bundle_id,
        ds_ident.team_id,
        &sb.installed_bin(),
    );
    sb.set_origin_policy(json!({
        "allow_mock_bundles": true,
        "chains": {
            "claude-desktop": claude_chain,
            "deepseek-desktop": ds_chain
        }
    }));

    // Default pairing -> BOTH start in `legacy_basic` (3 tools only)
    let p_claude = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "pair",
            "claude-desktop",
            "--app",
            claude_app.to_str().unwrap(),
            "--json",
        ],
        &[],
        None,
    ));
    assert_eq!(p_claude["data"]["management_scope"], "legacy_basic");
    let p_ds = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "pair",
            "deepseek-desktop",
            "--app",
            ds_app.to_str().unwrap(),
            "--json",
        ],
        &[],
        None,
    ));
    assert_eq!(p_ds["data"]["management_scope"], "legacy_basic");

    let mut mcp_c_leg = sb.spawn_installed_mcp("claude-desktop");
    mcp_c_leg.initialize();
    let c_leg_tools: Vec<String> = mcp_c_leg.tools_list(2)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(c_leg_tools, vec!["list_agents", "ask_agent", "get_result"]);
    let c_leg_send = mcp_c_leg.call_tool(
        3,
        "send_message",
        json!({ "to": "herdr/alpha/db@w1:p2", "body": "blocked in legacy" }),
    );
    assert!(c_leg_send.get("error").is_some() || c_leg_send["result"]["isError"] == true);
    mcp_c_leg.close_and_wait();

    // Per-client upgrade: upgrade ONLY `claude-desktop` -> 13 tools while `deepseek-desktop` stays 3 tools!
    let upg_c = parse_json_stdout(&sb.run_installed(
        &["manage", "upgrade", "claude-desktop", "--json"],
        &[],
        None,
    ));
    assert_eq!(upg_c["data"]["management_scope"], "full");

    let mut mcp_c_full = sb.spawn_installed_mcp("claude-desktop");
    mcp_c_full.initialize();
    assert_eq!(
        mcp_c_full.tools_list(2)["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        13
    );
    mcp_c_full.close_and_wait();

    let mut mcp_ds_leg = sb.spawn_installed_mcp("deepseek-desktop");
    mcp_ds_leg.initialize();
    assert_eq!(
        mcp_ds_leg.tools_list(2)["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        3,
        "upgrading claude-desktop must NOT upgrade deepseek-desktop"
    );
    mcp_ds_leg.close_and_wait();

    // Now upgrade `deepseek-desktop` (ambiguous origin) -> sensitive Phase 3 op triggers
    // independent local confirmation: cancel (`deny`) = `auth_denied` + 0 deliveries; `approve` = ok!
    let upg_ds = parse_json_stdout(&sb.run_installed(
        &["manage", "upgrade", "deepseek-desktop", "--json"],
        &[],
        None,
    ));
    assert_eq!(upg_ds["data"]["management_scope"], "full");

    sb.set_agent_status("w1:p2", "idle");
    let delivs_before_ds = sb.deliveries().len();
    sb.set_sensitive_auth_policy(json!({ "mode": "deny" }));
    let mut mcp_ds_full = sb.spawn_installed_mcp("deepseek-desktop");
    mcp_ds_full.initialize();
    let ds_denied = mcp_ds_full.call_tool(
        10,
        "send_message",
        json!({ "to": "herdr/alpha/db@w1:p2", "body": "denied ambiguous origin send" }),
    );
    assert_eq!(ds_denied["result"]["isError"], true);
    assert_eq!(
        ds_denied["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    assert_eq!(
        sb.deliveries().len(),
        delivs_before_ds,
        "canceled ambiguous-origin local confirmation must cause ZERO deliveries"
    );

    sb.set_sensitive_auth_policy(json!({ "mode": "approve" }));
    let ds_approved = mcp_ds_full.call_tool(
        11,
        "send_message",
        json!({ "to": "herdr/alpha/db@w1:p2", "body": "approved ambiguous origin send" }),
    );
    assert_eq!(
        ds_approved["result"]["isError"], false,
        "approved ambiguous-origin send must succeed: {ds_approved}"
    );
    assert_eq!(sb.deliveries().len(), delivs_before_ds + 1);
    mcp_ds_full.close_and_wait();
}

// ============================================================================
// AC4: Upgrade preserving config/presets/long-term cards/history, uninstall
// pause on running/queued/delivery_unknown (both `--wait` and explicit
// `--continue-with-active-work`), personal data preservation, reinstall +
// `--login-autostart` delivering ZERO old-queue items before confirmation,
// keeping `delivery_unknown` isolated for `resolve-delivery`, and `--purge-data`.
// ============================================================================
#[test]
fn ac4_upgrade_preservation_uninstall_pause_wait_proceed_reinstall_zero_old_delivery_and_purge() {
    let sb = MacosReleaseSandbox::new();
    sb.set_auth_policy(json!({ "mode": "approve" }));
    sb.set_origin_policy(json!({ "allow_mock_bundles": true, "chains": {} }));

    // 1. Install v1 bundle and seed config/presets, long-term card, ask history, & Claude config
    let dist_v1 = sb.root_dir.join("dist-v1");
    sb.package_bundle(&dist_v1, "arm64-upg-v1");
    assert!(sb.install_via_install_sh(&dist_v1, &[]).status.success());
    sb.start_daemon();

    let cfg_path = sb.config_dir.join("config.toml");
    let custom_cfg = "\
[retention]
max_age_days = 33

[main.presets.reviewer]
kind = \"claude\"
role = \"security reviewer\"
";
    fs::write(&cfg_path, custom_cfg).unwrap();

    // Long-term card (`card --remember`)
    let card_out = sb.run_herdr_installed(
        "w1:p1",
        &[
            "card",
            "--name",
            "架构",
            "--role",
            "System Architect",
            "--remember",
        ],
        None,
    );
    assert!(
        card_out.status.success(),
        "card --remember failed: {}",
        String::from_utf8_lossy(&card_out.stderr)
    );

    // Ask + reply history
    let hist_ask = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "ask",
            "herdr/alpha/db@w1:p2",
            "-s",
            "upgrade history",
            "--json",
        ],
        &[],
        Some("Keep this history across upgrade"),
    ));
    let hist_id = hist_ask["data"]["id"].as_str().unwrap().to_string();
    assert!(
        sb.run_herdr_installed(
            "w1:p2",
            &["reply", &hist_id, "--json"],
            Some("History reply ok")
        )
        .status
        .success()
    );

    // Seed Claude Desktop app + config so we also verify uninstall cleans managed desktop entry
    let _claude_app = sb.create_mock_app(
        "Claude",
        CLAUDE_BUNDLE_ID,
        CLAUDE_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let claude_cfg_path = sb
        .home_dir
        .join("Library/Application Support/Claude/claude_desktop_config.json");
    fs::create_dir_all(claude_cfg_path.parent().unwrap()).unwrap();
    fs::write(
        &claude_cfg_path,
        serde_json::to_string_pretty(&json!({
            "mcpServers": { "keep-me": { "command": "/usr/bin/true" } }
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(
        sb.run_installed(&["install", "--desktop", "claude-desktop"], &[], None)
            .status
            .success()
    );
    assert!(
        fs::read_to_string(&claude_cfg_path)
            .unwrap()
            .contains("patmat-manage")
    );

    // 2. Upgrade v1 -> v2 via install.sh -> config, presets, long-term card, and history preserved!
    let dist_v2 = sb.root_dir.join("dist-v2");
    sb.package_bundle(&dist_v2, "arm64-upg-v2");
    assert!(sb.install_via_install_sh(&dist_v2, &[]).status.success());

    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), custom_cfg);
    let presets = parse_json_stdout(&sb.run_installed(&["presets", "--json"], &[], None));
    assert!(
        presets["data"]["presets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "reviewer"),
        "custom preset must survive upgrade: {presets}"
    );
    let hist_res =
        parse_json_stdout(&sb.run_installed(&["manage", "result", &hist_id, "--json"], &[], None));
    assert_eq!(hist_res["data"]["reply"]["body"], "History reply ok");
    let me_p1 = parse_json_stdout(&sb.run_herdr_installed("w1:p1", &["me", "--json"], None));
    assert_eq!(me_p1["data"]["card"]["role"], "System Architect");

    // 3. Seed ALL 3 active-work categories: running + queued + delivery_unknown!
    sb.set_agent_status("w1:p1", "idle");
    sb.set_agent_status("w1:p2", "idle");
    let running_secret = "SECRET_RUNNING_BODY_DO_NOT_LEAK";
    let queued_secret = "SECRET_QUEUED_BODY_DO_NOT_LEAK";
    let unk_secret = "SECRET_UNKNOWN_BODY_DO_NOT_LEAK";

    let run_ask = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "ask",
            "herdr/alpha/web@w1:p1",
            "-s",
            "running work",
            "--json",
        ],
        &[],
        Some(running_secret),
    ));
    let run_id = run_ask["data"]["id"].as_str().unwrap().to_string();

    // w1:p1 is now working -> next ask queues behind it
    let q_ask = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "ask",
            "herdr/alpha/web@w1:p1",
            "-s",
            "queued work",
            "--json",
        ],
        &[],
        Some(queued_secret),
    ));
    assert_eq!(q_ask["data"]["delivery"], "queued");
    let q_id = q_ask["data"]["id"].as_str().unwrap().to_string();

    // w1:p2 gets a lost-ack send -> delivery_unknown
    sb.arm_lost_ack_once("w1:p2");
    let u_send = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "send",
            "herdr/alpha/db@w1:p2",
            "-s",
            "unknown work",
            "--json",
        ],
        &[],
        Some(unk_secret),
    ));
    let u_id = u_send["data"]["id"]
        .as_str()
        .or_else(|| u_send["error"]["request_id"].as_str())
        .unwrap()
        .to_string();

    // 4. Default `patmat uninstall --dry-run` AND `patmat uninstall`: lists all 3, ZERO body leak,
    //    pauses by default without removing plist or symlinks!
    let dry_un = sb.run_installed(&["uninstall", "--dry-run", "--json"], &[], None);
    let dry_raw = String::from_utf8_lossy(&dry_un.stdout);
    assert!(!dry_raw.contains(running_secret));
    assert!(!dry_raw.contains(queued_secret));
    assert!(!dry_raw.contains(unk_secret));
    let dry_doc = parse_json_stdout(&dry_un);
    assert!(
        dry_doc["data"]["uninstall_impact"]["running_count"]
            .as_u64()
            .unwrap_or(0)
            >= 1
            || dry_doc["data"]["uninstall_impact"]["work"]["running_count"]
                .as_u64()
                .unwrap_or(0)
                >= 1
    );
    assert_eq!(dry_doc["data"]["uninstall_impact"]["pause_enforced"], true);

    let def_un = sb.run_installed(&["uninstall", "--json"], &[], None);
    assert!(
        !def_un.status.success(),
        "default uninstall must pause when active work exists"
    );
    assert!(
        sb.plist_path().is_file(),
        "paused uninstall must NOT remove plist"
    );
    assert!(sb.home_dir.join(".local/bin/patmat").exists());

    // 5. `--wait --wait-timeout 5`: clears all 3 items from background thread -> uninstall succeeds!
    let launcher = sb.installed_launcher();
    let path_env = sb.path_env();
    let home = sb.home_dir.clone();
    let mock_state = sb.mock_state.clone();
    let state_dir = sb.state_dir.clone();
    let config_dir = sb.config_dir.clone();
    let service_dir = sb.service_dir.clone();
    let socket = sb.socket_path.clone();
    let herdr_sock = sb.herdr_sock.to_string_lossy().into_owned();
    let lbin = sb.launchctl_bin.clone();
    let llog_p = sb.launchctl_log.clone();
    let lstate_p = sb.launchctl_state.clone();
    let apps = sb.apps_dir.clone();
    let run_id_c = run_id.clone();
    let q_id_c = q_id.clone();
    let u_id_c = u_id.clone();

    let settler = thread::spawn(move || {
        thread::sleep(Duration::from_millis(250));
        let run_cmd = |args: &[&str], herdr_pane: Option<&str>, body: Option<&str>| {
            let mut c = Command::new(&launcher);
            c.args(args);
            c.env_clear();
            c.env("PATH", &path_env);
            c.env("HOME", &home);
            c.env("MOCK_STATE", &mock_state);
            c.env("PATMAT_TEST_MODE", "1");
            c.env("PATMAT_STATE_DIR", &state_dir);
            c.env("PATMAT_INSTALL_STATE_DIR", &state_dir);
            c.env("PATMAT_CONFIG_DIR", &config_dir);
            c.env("PATMAT_SERVICE_DIR", &service_dir);
            c.env("PATMAT_SOCKET", &socket);
            c.env("PATMAT_LAUNCHCTL_BIN", &lbin);
            c.env("SANDBOX_LAUNCHCTL_LOG", &llog_p);
            c.env("SANDBOX_LAUNCHCTL_STATE", &lstate_p);
            c.env("PATMAT_DESKTOP_PROBE_ROOT", &apps);
            if let Some(p) = herdr_pane {
                c.env("HERDR_ENV", "1");
                c.env("HERDR_PANE_ID", p);
                c.env("HERDR_SOCKET_PATH", &herdr_sock);
            }
            if body.is_some() {
                c.stdin(Stdio::piped());
            } else {
                c.stdin(Stdio::null());
            }
            c.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut ch = c.spawn().unwrap();
            if let Some(b) = body {
                ch.stdin.as_mut().unwrap().write_all(b.as_bytes()).unwrap();
            }
            ch.wait_with_output().unwrap()
        };
        assert!(
            run_cmd(&["manage", "cancel", &q_id_c, "--json"], None, None)
                .status
                .success()
        );
        assert!(
            run_cmd(
                &[
                    "manage",
                    "resolve-delivery",
                    &u_id_c,
                    "--action",
                    "abandon",
                    "--json"
                ],
                None,
                None
            )
            .status
            .success()
        );
        assert!(
            run_cmd(
                &["reply", &run_id_c, "--json"],
                Some("w1:p1"),
                Some("settled")
            )
            .status
            .success()
        );
    });

    let wait_un = sb.run_installed(
        &["uninstall", "--wait", "--wait-timeout", "5", "--json"],
        &[],
        None,
    );
    settler.join().unwrap();
    assert!(
        wait_un.status.success(),
        "uninstall --wait should succeed once work settles: stdout={} stderr={}",
        String::from_utf8_lossy(&wait_un.stdout),
        String::from_utf8_lossy(&wait_un.stderr)
    );
    assert!(
        !sb.plist_path().exists(),
        "uninstall --wait must remove plist"
    );
    assert!(!sb.home_dir.join(".local/bin/patmat").exists());
    // Claude desktop managed entry removed while unrelated `keep-me` preserved!
    let claude_after_un = fs::read_to_string(&claude_cfg_path).unwrap();
    assert!(!claude_after_un.contains("patmat-manage"));
    assert!(claude_after_un.contains("keep-me"));
    // Personal data preserved!
    assert!(cfg_path.is_file());
    assert!(sb.state_dir.join("state.sqlite3").is_file());

    // Clear the empty gate file & reinstall v2 for explicit `--continue-with-active-work` +
    // reinstall zero-old-delivery test!
    let _ = fs::remove_file(sb.state_dir.join("queue-resume-gate.json"));
    assert!(sb.install_via_install_sh(&dist_v2, &[]).status.success());
    sb.set_agent_status("w1:p1", "working");
    sb.set_agent_status("w1:p2", "idle");

    // Enqueue 1 confirmed-unsent queued item on busy w1:p1 AND 1 delivery_unknown on w1:p2
    let old_q = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "ask",
            "herdr/alpha/web@w1:p1",
            "-s",
            "old queued item",
            "--json",
        ],
        &[],
        Some("OLD_QUEUE_ITEM_MUST_WAIT_FOR_CONFIRM"),
    ));
    assert_eq!(old_q["data"]["delivery"], "queued");
    let old_q_id = old_q["data"]["id"].as_str().unwrap().to_string();

    sb.arm_lost_ack_once("w1:p2");
    let old_u = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "send",
            "herdr/alpha/db@w1:p2",
            "-s",
            "old unknown item",
            "--json",
        ],
        &[],
        Some("OLD_UNKNOWN_ITEM_MUST_STAY_ISOLATED"),
    ));
    let old_u_id = old_u["data"]["id"]
        .as_str()
        .or_else(|| old_u["error"]["request_id"].as_str())
        .unwrap()
        .to_string();

    // 6. Explicit `--continue-with-active-work`: unloads & removes plist, preserves personal data,
    //    and arms `queue-resume-gate.json`!
    sb.clear_launchctl_log();
    let proceed_un = sb.run_installed(
        &["uninstall", "--continue-with-active-work", "--json"],
        &[],
        None,
    );
    assert!(
        proceed_un.status.success(),
        "uninstall --continue-with-active-work failed: {}",
        String::from_utf8_lossy(&proceed_un.stderr)
    );
    assert!(sb.launchctl_log().contains("bootout gui/"));
    assert!(!sb.plist_path().exists());
    assert!(cfg_path.is_file());
    let gate_doc: Value = serde_json::from_str(
        &fs::read_to_string(sb.state_dir.join("queue-resume-gate.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(gate_doc["paused"], true);

    // 7. Stop daemon, make w1:p1 idle, reinstall v2, start via plist `--login-autostart` ->
    //    MUST deliver ZERO old-queue items before explicit confirmation!
    sb.stop_daemon_gracefully();
    sb.set_agent_status("w1:p1", "idle");
    let p1_delivs_before = sb.deliveries_for_pane("w1:p1").len();
    let p2_delivs_before = sb.deliveries_for_pane("w1:p2").len();

    assert!(sb.install_via_install_sh(&dist_v2, &[]).status.success());
    let plist_xml = fs::read_to_string(sb.plist_path()).unwrap();
    let prog_args = extract_plist_program_args(&plist_xml);
    let child = sb.spawn_plist_program_args(&prog_args, "reinstall-login-session");
    *sb.daemon_child.borrow_mut() = Some(child);
    wait_until(Duration::from_secs(6), "reinstalled daemon ready", || {
        sb.run_installed(&["daemon", "status", "--json"], &[], None)
            .status
            .success()
    });

    // Wait 500ms and assert ZERO old-queue deliveries happened automatically!
    thread::sleep(Duration::from_millis(500));
    assert_eq!(
        sb.deliveries_for_pane("w1:p1").len(),
        p1_delivs_before,
        "reinstall + login-autostart MUST NOT deliver old queued item before user confirmation!"
    );
    assert_eq!(
        sb.deliveries_for_pane("w1:p2").len(),
        p2_delivs_before,
        "delivery_unknown item MUST NEVER auto-deliver"
    );

    let st_gated = parse_json_stdout(&sb.run_installed(&["daemon", "status", "--json"], &[], None));
    assert_eq!(st_gated["data"]["queue_paused_pending_confirm"], true);

    // Preview with `--dry-run` (still zero delivery)
    let rq_dry = parse_json_stdout(&sb.run_installed(
        &["daemon", "resume-queue", "--dry-run", "--json"],
        &[],
        None,
    ));
    assert_eq!(rq_dry["ok"], true);
    assert_eq!(sb.deliveries_for_pane("w1:p1").len(), p1_delivs_before);

    // Confirm with `--confirm` -> old queued item on w1:p1 delivers, while delivery_unknown on w1:p2 stays isolated!
    let rq_ok = parse_json_stdout(&sb.run_installed(
        &["daemon", "resume-queue", "--confirm", "--json"],
        &[],
        None,
    ));
    assert_eq!(rq_ok["ok"], true);
    wait_until(
        Duration::from_secs(5),
        "confirmed old queued item delivered",
        || sb.deliveries_for_pane("w1:p1").len() == p1_delivs_before + 1,
    );
    assert!(
        sb.deliveries_for_pane("w1:p1").last().unwrap()["text"]
            .as_str()
            .unwrap()
            .contains("OLD_QUEUE_ITEM_MUST_WAIT_FOR_CONFIRM")
    );
    // delivery_unknown on w1:p2 STILL NOT auto-delivered; resolve it explicitly via `manage resolve-delivery`!
    assert_eq!(sb.deliveries_for_pane("w1:p2").len(), p2_delivs_before);
    let resolve_old_u = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "resolve-delivery",
            &old_u_id,
            "--action",
            "abandon",
            "--json",
        ],
        &[],
        None,
    ));
    assert_eq!(resolve_old_u["ok"], true);
    // Reply to the resumed old ask so zero active work remains before testing clean `--purge-data`.
    assert!(
        sb.run_herdr_installed(
            "w1:p1",
            &["reply", &old_q_id, "--json"],
            Some("resumed work done")
        )
        .status
        .success()
    );

    // 8. Explicit `--purge-data`: MUST fail closed while daemon is running; succeeds after daemon stop!
    let purge_while_running = sb.run_installed(&["uninstall", "--purge-data", "--json"], &[], None);
    assert!(
        !purge_while_running.status.success(),
        "--purge-data must fail closed while daemon is still running"
    );
    assert!(cfg_path.is_file(), "failed purge must keep config intact");

    sb.stop_daemon_gracefully();
    let purge_ok = sb.run_installed(&["uninstall", "--purge-data", "--json"], &[], None);
    assert!(
        purge_ok.status.success(),
        "--purge-data after daemon stop failed: stdout={} stderr={}",
        String::from_utf8_lossy(&purge_ok.stdout),
        String::from_utf8_lossy(&purge_ok.stderr)
    );
    assert!(
        !sb.config_dir.exists(),
        "--purge-data must remove config dir"
    );
    assert!(!sb.state_dir.exists(), "--purge-data must remove state dir");
    assert!(!sb.plist_path().exists(), "--purge-data must remove plist");
}
