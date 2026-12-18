//! Phase 3 Multi-Entry 13-Operation & Five-CLI Collaboration Acceptance Suite (Issue #52).
//!
//! Exercises the compiled `patmat-rs` daemon, CLI, `patmat-manage` MCP server, `dsh-bridge`,
//! private file relay, and SQLite v5 store end-to-end across isolated temp directories, stateful
//! dual-`herdr` (`alpha`, `beta`) + `hc` (`app`) mock hosts, real macOS PTY shells, real-schema
//! `agy`/`codex`/`claude`/`grok` transcript fixtures, and `fake_acp_peer.mjs` for formal `dsh`
//! ACP execution — with ZERO mutations to user dotfiles, ZERO live GUI desktop clicks, and ZERO
//! paid live LLM API calls.
//!
//! Strict honesty boundary:
//! - Passing tests here constitute `compiled-binary/sandbox/mock-host` verification ONLY.
//! - Live desktop GUI runs and paid live LLM turns remain explicitly tracked as `UNVERIFIED` in
//!   `docs/verification/issue-52-multi-entry-five-cli.md`.
//!
//! Test coverage map (Issue #52 AC1–AC5):
//! 1. `ac1_six_entry_surfaces_x_13_management_ops`:
//!    All 4 desktop client profiles (`antigravity-desktop`, `codex-desktop` Codex view,
//!    `deepseek-desktop` with ambiguous-origin confirmation, `claude-desktop`) AND both explicit
//!    management CLI environments (ordinary terminal `agy` + Herdr-hosted `agy` without borrowing
//!    pane identity) each independently exercise ALL 13 management operations end-to-end.
//! 2. `ac2_dual_herdr_hc_same_name_multi_entry_concurrency_and_isolation`:
//!    Dual `herdr` sessions (`alpha`, `beta`) + `hc` (`app`) with same-name `worker` targets;
//!    multi-entry concurrent management of a shared sub-agent; parent observation & non-interference
//!    during management turn; busy non-preemption; stale interrupt; popup generation change;
//!    force-close impact scope re-verification; confirmed true parent exit (vs transient host
//!    unreachable); ordinary peer direct-chat & single-level isolation negatives.
//! 3. `ac3_auth_security_matrix_upgrade_ambiguity_revoke_session_and_relay`:
//!    Legacy 3-tool pairing + per-client upgrade; ambiguous-origin human confirmation & cancel
//!    (zero side effects); revoke vs disconnect difference; continuous CLI 15-minute idle expiry
//!    & `--poll` non-renewal + non-inheritance; unbindable per-op auth fallback; `--yes` denial;
//!    private file relay non-escalation & zero unauthorized side effects.
//! 4. `ac4_five_execution_clis_full_lifecycle_and_multi_delegation_aggregation`:
//!    All 5 execution CLIs (`agy`, `codex`, `dsh`, `claude`, `grok`) end-to-end start, send/recv,
//!    follow-up, steer, native approval & human-only block feedback, interrupt, result collection,
//!    and exit (including formal ACP `dsh` `close_agent` & owned `dsh` sub-agent cascade with
//!    `pane_writes.log == 0` while unmanaged `dsh` panes fail closed exit 12); plus single-entry
//!    individual delegation to all 5 CLIs aggregating out-of-order replies, auto-results, late
//!    corrections without double-advancing, and partial failure without hiding sibling progress.
//! 5. `ac5_cross_entry_recovery_delivery_unknown_bystander_and_zero_leak_scan`:
//!    Lost-ID cross-entry recovery across all 3 task kinds (management, parent-child, peer);
//!    summary-only listing + on-demand detail fetch + unstarted cancel; bystander non-consumption
//!    vs initiator pull suppression; `delivery_unknown` target-only pause + all 3 human resolution
//!    modes (`confirm_received`, `abandon`, confirmed `redispatch` with linked new ID & duplicate
//!    rejection); full-tree byte-level sensitive-data leak scan (credentials, screen bodies,
//!    single/multiline CJK drafts, dialog text & answers == 0 leaks).

#![cfg(feature = "test-support")]

#[path = "common/desktop.rs"]
mod desktop_common;
#[path = "common/relay_http.rs"]
mod relay_http;

use std::collections::HashMap;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use patmat::desktop::{
    PeerArgvContext, ProcessArgvRole, SigningPolicy, VerifiedChain, antigravity,
    classify_process_argv_with_peer, claude, codex, deepseek,
};
use patmat_core::identity::HostKind;
use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

const DSH_SECRET_CANARY: &str = "sk-patmat-issue52-dsh-secret-never-persist";
const SCREEN_CANARY_52: &str = "PM52_SECRET_SCREEN_BODY_CANARY_NEVER_PERSIST";
const DRAFT_CANARY_52: &str = "PM52_SECRET_DRAFT_CANARY_中文多行草稿_NEVER_PERSIST";
const DIALOG_CANARY_52: &str = "PM52_SECRET_DIALOG_PROMPT_CANARY_NEVER_PERSIST";

const ALL_13_MANAGEMENT_TOOLS: &[&str] = &[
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
    "resolve_delivery",
];

// ---------------------------------------------------------------------------
// Shared utilities
// ---------------------------------------------------------------------------

fn patmat_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
}

fn fixture_acp_peer_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("dsh")
        .join("fake_acp_peer.mjs")
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn parse_json_stdout(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON stdout ({e}):\nstatus={:?}\nstdout={}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        )
    })
}

fn run_with_stdin(mut cmd: Command, stdin_body: Option<&str>) -> Output {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(body) = stdin_body {
        cmd.stdin(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn command");
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(body.as_bytes()).expect("write stdin");
        }
        child.wait_with_output().expect("wait command")
    } else {
        cmd.stdin(Stdio::null());
        cmd.output().expect("run command")
    }
}

fn wait_until(timeout: Duration, desc: &str, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        thread::sleep(Duration::from_millis(35));
    }
    panic!("timed out after {timeout:?} waiting for: {desc}");
}

fn collect_all_files(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                collect_all_files(&p, out);
            } else if meta.is_file() {
                out.push(p);
            }
        }
    }
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn blocking_approval_screen(label: &str) -> String {
    format!(
        "Tool call pending approval: {label}\nDo you want to allow this command?\n1. Yes, allow once\n2. No, reject\n"
    )
}

fn human_only_trust_screen() -> String {
    "Folder access\nTrust this folder?\n/tmp/untrusted-repo\nYour trust decision will be saved.\n› 1. Trust and continue\n  2. Quit\n".to_string()
}

fn clean_herdr_idle_screen() -> String {
    "\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n  ? for shortcuts\n".to_string()
}

fn draft_screen_with_canary(canary: &str) -> String {
    format!("› line one {canary}\n  second line draft\n  tab to queue message\n")
}

// ---------------------------------------------------------------------------
// Desktop verified-chain builders for all 4 real desktop profiles
// ---------------------------------------------------------------------------

fn build_antigravity_chain(app: &Path, patmat_bin: &Path) -> VerifiedChain {
    let canonical = fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
    let ls_node = desktop_common::mock_process_node(
        0,
        0,
        0,
        canonical.join(antigravity::LANGUAGE_SERVER_RELATIVE_PATH),
        true,
        desktop_common::mock_signed_sig(
            antigravity::LANGUAGE_SERVER_SIGNING_ID,
            antigravity::TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
    );
    desktop_common::mock_helper_launch_chain(
        &canonical,
        antigravity::BUNDLE_ID,
        antigravity::TEAM_ID,
        vec![ls_node],
        patmat_bin,
    )
}

fn build_codex_desktop_chain(app: &Path, patmat_bin: &Path) -> VerifiedChain {
    let canonical = fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
    let codex_cli = desktop_common::mock_process_node_with_role(
        2002,
        2001,
        2_500_000,
        canonical.join(codex::CODEX_CLI_APP_REL_PATH),
        true,
        desktop_common::mock_signed_sig_with_bundle(
            codex::CODEX_CLI_APP_BUNDLE_ID,
            codex::CODEX_CLI_APP_SIGNING_ID,
            codex::CODEX_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
        Some(ProcessArgvRole::CodexCliAppServer),
    );
    let aperitif = desktop_common::mock_process_node_with_role(
        2001,
        1000,
        2_000_000,
        canonical.join(format!(
            "{}/159.0.8154.59/{}",
            codex::CODEX_APERITIF_FRAMEWORK_VERSIONS_PREFIX,
            codex::CODEX_APERITIF_HELPER_SUFFIX
        )),
        true,
        desktop_common::mock_signed_sig_with_bundle(
            codex::CODEX_APERITIF_HELPER_BUNDLE_ID,
            codex::CODEX_APERITIF_HELPER_SIGNING_ID,
            codex::CODEX_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
        Some(ProcessArgvRole::CodexAperitifNodeService),
    );
    desktop_common::mock_helper_launch_chain(
        &canonical,
        codex::CODEX_BUNDLE_ID,
        codex::CODEX_TEAM_ID,
        vec![codex_cli, aperitif],
        patmat_bin,
    )
}

fn build_deepseek_desktop_chain(app: &Path, patmat_bin: &Path) -> VerifiedChain {
    let canonical = fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
    desktop_common::mock_direct_launch_chain(
        &canonical,
        deepseek::EXPECTED_BUNDLE_ID,
        deepseek::EXPECTED_TEAM_ID,
        patmat_bin,
    )
}

fn build_claude_desktop_chain(app: &Path, patmat_bin: &Path) -> VerifiedChain {
    let canonical = fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
    let disclaimer_exe = canonical.join(claude::DISCLAIMER_HELPER_RELATIVE_PATH);
    let peer_exe = fs::canonicalize(patmat_bin).unwrap_or_else(|_| patmat_bin.to_path_buf());
    let peer_ctx = PeerArgvContext {
        canonical_peer_executable: &peer_exe,
        trusted_patmat_executable: &peer_exe,
    };
    let disclaimer_str = disclaimer_exe.to_string_lossy().into_owned();
    let peer_str = peer_exe.to_string_lossy().into_owned();
    let role = classify_process_argv_with_peer(
        &disclaimer_exe,
        &[
            &disclaimer_str,
            "--pgroup",
            "--",
            &peer_str,
            "mcp",
            "--manage",
            "--client",
            claude::CLIENT_ID,
        ],
        Some(&peer_ctx),
        |p| Some(p.to_path_buf()),
    );
    assert_eq!(role, Some(ProcessArgvRole::ClaudeDisclaimerMcp));
    let sig = desktop_common::mock_signed_sig(
        claude::DISCLAIMER_HELPER_SIGNING_ID,
        claude::EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
        false,
    );
    let helper =
        desktop_common::mock_process_node_with_role(0, 0, 0, disclaimer_exe, true, sig, role);
    desktop_common::mock_helper_launch_chain(
        &canonical,
        claude::EXPECTED_BUNDLE_ID,
        claude::EXPECTED_TEAM_ID,
        vec![helper],
        patmat_bin,
    )
}

// ---------------------------------------------------------------------------
// Interactive MCP & Raw IPC & PTY Shell Helpers
// ---------------------------------------------------------------------------

struct McpSession {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: i64,
}

impl McpSession {
    fn send_raw(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().expect("mcp stdin open");
        writeln!(stdin, "{msg}").expect("write mcp stdin");
        stdin.flush().expect("flush mcp stdin");
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read mcp stdout");
        assert!(n > 0, "MCP process closed stdout unexpectedly");
        serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("invalid MCP JSON ({e}): {line:?}"))
    }

    fn initialize(&mut self) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "phase3-acceptance", "version": "1.0" }
            }
        }));
        let resp = self.recv();
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        resp
    }

    fn tools_list(&mut self) -> Vec<String> {
        let id = self.next_id;
        self.next_id += 1;
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/list",
            "params": {}
        }));
        let resp = self.recv();
        resp["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("expected tools array, got {resp}"))
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    }

    fn call_tool(&mut self, name: &str, arguments: Value, meta: Option<Value>) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let mut params = json!({
            "name": name,
            "arguments": arguments,
        });
        if let Some(m) = meta {
            params["_meta"] = m;
        }
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": params,
        }));
        self.recv()
    }

    fn call_ok(&mut self, name: &str, arguments: Value, meta: Option<Value>) -> Value {
        let resp = self.call_tool(name, arguments, meta);
        assert_eq!(
            resp["result"]["isError"], false,
            "expected MCP tool `{name}` success, got: {resp}"
        );
        resp["result"]["structuredContent"]["data"].clone()
    }

    fn close(mut self) {
        self.stdin.take();
        let _ = self.child.wait();
    }
}

impl Drop for McpSession {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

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
            assert!(!ptr.is_null(), "ttyname returned null");
            std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
        };
        PtyPair {
            master_fd: master,
            slave_fd: slave,
            tty_name,
        }
    }

    fn spawn_shell(&self, sb: &AcceptanceSandbox, extra_envs: &[(&str, &str)]) -> PtyShell {
        let c_tty = std::ffi::CString::new(self.tty_name.as_str()).unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.env_clear();
        sb.apply_base_env(&mut cmd);
        cmd.env("PATMAT_BIN", patmat_bin_path());
        for &(k, v) in extra_envs {
            cmd.env(k, v);
        }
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
            .prefix("pm52pty-")
            .tempdir_in(if cfg!(target_os = "macos") {
                PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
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

#[allow(dead_code)]
impl PtyShell {
    fn pid(&self) -> u32 {
        self.child.id()
    }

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
        let deadline = Instant::now() + Duration::from_secs(20);
        while !done_file.exists() {
            self.drain_master();
            assert!(
                Instant::now() < deadline,
                "timed out waiting for PTY command: {script}"
            );
        }
        let rc = fs::read_to_string(&rc_file)
            .unwrap_or_default()
            .trim()
            .parse::<i32>()
            .unwrap_or(-1);
        let stdout = fs::read_to_string(&out_file).unwrap_or_default();
        let stderr = fs::read_to_string(&err_file).unwrap_or_default();
        (rc, stdout, stderr)
    }

    fn drain_master(&self) {
        let mut pfd = libc::pollfd {
            fd: self.master_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&raw mut pfd, 1, 20) };
        if ready > 0 && (pfd.revents & libc::POLLIN) != 0 {
            let mut trash = [0u8; 4096];
            let _ = unsafe {
                libc::read(
                    self.master_fd,
                    trash.as_mut_ptr().cast::<libc::c_void>(),
                    trash.len(),
                )
            };
        }
    }

    fn exit_and_wait(mut self) {
        let cmd = b"exit 0\n";
        let _ = unsafe {
            libc::write(
                self.master_fd,
                cmd.as_ptr().cast::<libc::c_void>(),
                cmd.len(),
            )
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            self.drain_master();
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
        }
        unsafe {
            let _ = libc::tcflush(self.master_fd, libc::TCIOFLUSH);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for PtyShell {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcflush(self.master_fd, libc::TCIOFLUSH);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------------------
// Unified Stateful Dual-Herdr + HC + 5-CLI + 4-Desktop Sandbox
// ---------------------------------------------------------------------------

#[allow(dead_code)]
struct PairedDesktopApps {
    antigravity_app: PathBuf,
    codex_app: PathBuf,
    deepseek_app: PathBuf,
    claude_app: PathBuf,
    chains: Vec<(&'static str, VerifiedChain)>,
}

struct AcceptanceSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    config_dir: PathBuf,
    state_dir: PathBuf,
    mock_state: PathBuf,
    apps_dir: PathBuf,
    socket_path: PathBuf,
    xdg_runtime_dir: PathBuf,
    mcp_log: PathBuf,
    acp_log: PathBuf,
    pane_write_spy_log: PathBuf,
    codex_home: PathBuf,
    agy_data_dir: PathBuf,
    claude_config_dir: PathBuf,
    grok_home: PathBuf,
    herdr_alpha_sock: String,
    herdr_beta_sock: String,
    hc_sock: String,
    proj_alpha: PathBuf,
    proj_beta: PathBuf,
    proj_hc: PathBuf,
}

impl AcceptanceSandbox {
    fn new(prefix: &str) -> Self {
        let root = TempDir::new().expect("create temp root");
        let sock_dir = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(if cfg!(target_os = "macos") {
                PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .expect("create short sock dir");
        fs::set_permissions(sock_dir.path(), Permissions::from_mode(0o700)).unwrap();

        let bin_dir = root.path().join("bin");
        let home_dir = root.path().join("home");
        let config_dir = root.path().join("config");
        let state_dir = root.path().join("daemon-state");
        let mock_state = root.path().join("mock-state");
        let apps_dir = root.path().join("Applications");
        let xdg_runtime_dir = sock_dir.path().join("xdg");
        let hc_dir = xdg_runtime_dir.join("herdr-core");
        let mcp_log = root.path().join("mcp-redacted.log");
        let acp_log = mock_state.join("acp.log");
        let pane_write_spy_log = mock_state.join("pane_writes.log");

        let codex_home = root.path().join("codex-home");
        let agy_data_dir = root.path().join("agy-data");
        let claude_config_dir = root.path().join("claude-config");
        let grok_home = root.path().join("grok-home");

        let proj_alpha = root.path().join("proj-alpha");
        let proj_beta = root.path().join("proj-beta");
        let proj_hc = root.path().join("proj-hc");

        for d in [
            &bin_dir,
            &home_dir,
            &config_dir,
            &state_dir,
            &mock_state,
            &apps_dir,
            &xdg_runtime_dir,
            &hc_dir,
            &codex_home.join("sessions/2026/12/18"),
            &agy_data_dir.join("brain"),
            &claude_config_dir.join("projects"),
            &grok_home.join("sessions"),
            &proj_alpha,
            &proj_beta,
            &proj_hc,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&state_dir, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&config_dir, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&xdg_runtime_dir, Permissions::from_mode(0o700)).unwrap();

        let alpha_sock_p = sock_dir.path().join("herdr-alpha.sock");
        let beta_sock_p = sock_dir.path().join("herdr-beta.sock");
        let hc_sock_p = hc_dir.join("app.sock");
        fs::write(&alpha_sock_p, "mock").unwrap();
        fs::write(&beta_sock_p, "mock").unwrap();
        fs::write(&hc_sock_p, "mock").unwrap();
        let herdr_alpha_sock = fs::canonicalize(&alpha_sock_p)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let herdr_beta_sock = fs::canonicalize(&beta_sock_p)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let hc_sock = fs::canonicalize(&hc_sock_p)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        fs::write(
            state_dir.join("test_auth_policy.json"),
            json!({"mode": "approve"}).to_string(),
        )
        .unwrap();
        fs::write(
            state_dir.join("test_sensitive_auth_policy.json"),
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
            state_dir,
            mock_state,
            apps_dir,
            socket_path,
            xdg_runtime_dir,
            mcp_log,
            acp_log,
            pane_write_spy_log,
            codex_home,
            agy_data_dir,
            claude_config_dir,
            grok_home,
            herdr_alpha_sock,
            herdr_beta_sock,
            hc_sock,
            proj_alpha,
            proj_beta,
            proj_hc,
        };
        sb.install_dummy_clis();
        sb.install_mock_herdr();
        sb.install_mock_hc();
        sb.seed_default_dual_herdr_and_hc();
        sb
    }

    fn path_env(&self) -> String {
        let sys =
            std::env::var("PATH").unwrap_or_else(|_| "/opt/homebrew/bin:/usr/bin:/bin".into());
        format!("{}:{sys}", self.bin_dir.display())
    }

    fn apply_base_env(&self, cmd: &mut Command) {
        cmd.env("PATH", self.path_env());
        cmd.env("HOME", &self.home_dir);
        cmd.env("XDG_RUNTIME_DIR", &self.xdg_runtime_dir);
        cmd.env("PATMAT_CONFIG_DIR", &self.config_dir);
        cmd.env("PATMAT_STATE_DIR", &self.state_dir);
        cmd.env("PATMAT_SOCKET", &self.socket_path);
        cmd.env("PATMAT_TEST_MODE", "1");
        cmd.env("PATMAT_MCP_LOG", &self.mcp_log);
        cmd.env("MOCK_STATE", &self.mock_state);
        cmd.env("CODEX_HOME", &self.codex_home);
        cmd.env("ANTIGRAVITY_CLI_DATA_DIR", &self.agy_data_dir);
        cmd.env("CLAUDE_CONFIG_DIR", &self.claude_config_dir);
        cmd.env("GROK_HOME", &self.grok_home);
        cmd.env("DEEPSEEK_API_KEY", DSH_SECRET_CANARY);
        cmd.env("FAKE_ACP_LOG", &self.acp_log);
        cmd.env("PATMAT_TEST_QUEUE_POLL_MS", "35");
        cmd.env("PATMAT_TEST_AUTO_RESULT_POLL_MS", "45");
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(patmat_bin_path());
        c.args(args);
        c.env_clear();
        self.apply_base_env(&mut c);
        c
    }

    fn run_manage(&self, args: &[&str], stdin_body: Option<&str>) -> Output {
        run_with_stdin(self.cmd(args), stdin_body)
    }

    fn run_manage_in_herdr_pane(
        &self,
        session_sock: &str,
        pane_id: &str,
        args: &[&str],
        stdin_body: Option<&str>,
    ) -> Output {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "1");
        c.env("HERDR_PANE_ID", pane_id);
        c.env("HERDR_SOCKET_PATH", session_sock);
        run_with_stdin(c, stdin_body)
    }

    fn run_herdr_agent(
        &self,
        session_sock: &str,
        pane_id: &str,
        args: &[&str],
        stdin_body: Option<&str>,
    ) -> Output {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "1");
        c.env("HERDR_PANE_ID", pane_id);
        c.env("HERDR_SOCKET_PATH", session_sock);
        run_with_stdin(c, stdin_body)
    }

    fn run_hc_agent(&self, term_addr: &str, args: &[&str], stdin_body: Option<&str>) -> Output {
        let mut c = self.cmd(args);
        c.env("HC_TERMINAL_ID", term_addr);
        c.env("HC_SOCKET", &self.hc_sock);
        run_with_stdin(c, stdin_body)
    }

    fn spawn_manage_mcp(&self, client_id: &str) -> McpSession {
        let mut cmd = self.cmd(&["mcp", "--manage", "--client", client_id]);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn patmat-manage mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut sess = McpSession {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        };
        let _ = sess.initialize();
        sess
    }

    fn set_auth_policy(&self, mode: &str) {
        fs::write(
            self.state_dir.join("test_auth_policy.json"),
            json!({ "mode": mode }).to_string(),
        )
        .unwrap();
    }

    fn set_sensitive_auth_policy(&self, mode: &str) {
        fs::write(
            self.state_dir.join("test_sensitive_auth_policy.json"),
            json!({ "mode": mode }).to_string(),
        )
        .unwrap();
    }

    fn set_test_clock(&self, now_ms: i64) {
        fs::write(self.state_dir.join("test_clock_ms.txt"), now_ms.to_string()).unwrap();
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
        let exe = macos.join(name);
        fs::write(&exe, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&exe, Permissions::from_mode(0o755)).unwrap();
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

    fn setup_all_four_desktop_clients(&self, scope: &str) -> PairedDesktopApps {
        let bin = patmat_bin_path();
        let antigravity_app = self.create_mock_app(
            "Antigravity",
            antigravity::BUNDLE_ID,
            antigravity::TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
        );
        let codex_app = self.create_mock_app(
            "ChatGPT",
            codex::CODEX_BUNDLE_ID,
            codex::CODEX_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
        );
        let deepseek_app = self.create_mock_app(
            "DeepSeek Harness",
            deepseek::EXPECTED_BUNDLE_ID,
            deepseek::EXPECTED_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
        );
        let claude_app = self.create_mock_app(
            "Claude",
            claude::EXPECTED_BUNDLE_ID,
            claude::EXPECTED_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
        );
        let chains = vec![
            (
                antigravity::CLIENT_ID,
                build_antigravity_chain(&antigravity_app, &bin),
            ),
            (
                codex::CODEX_CLIENT_ID,
                build_codex_desktop_chain(&codex_app, &bin),
            ),
            (
                deepseek::CLIENT_ID,
                build_deepseek_desktop_chain(&deepseek_app, &bin),
            ),
            (
                claude::CLIENT_ID,
                build_claude_desktop_chain(&claude_app, &bin),
            ),
        ];
        self.set_mock_chains(&chains);

        for (cid, app) in [
            (antigravity::CLIENT_ID, &antigravity_app),
            (codex::CODEX_CLIENT_ID, &codex_app),
            (deepseek::CLIENT_ID, &deepseek_app),
            (claude::CLIENT_ID, &claude_app),
        ] {
            let out = self.run_manage(
                &[
                    "manage",
                    "pair",
                    cid,
                    "--app",
                    app.to_str().unwrap(),
                    "--scope",
                    scope,
                    "--json",
                ],
                None,
            );
            assert!(
                out.status.success(),
                "pair {cid} failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        PairedDesktopApps {
            antigravity_app,
            codex_app,
            deepseek_app,
            claude_app,
            chains,
        }
    }

    fn install_dummy_clis(&self) {
        for (cli, ver) in [
            ("agy", "1.6.0-mock"),
            ("codex", "codex-cli 0.177.3-mock"),
            ("claude", "2.1.346 (Claude Code mock)"),
            ("grok", "1.0.112-mock"),
        ] {
            let p = self.bin_dir.join(cli);
            fs::write(
                &p,
                format!(
                    "#!/bin/sh\nif [ \"${{1:-}}\" = \"--version\" ]; then printf '{ver}\\n'; fi\nexit 0\n"
                ),
            )
            .unwrap();
            fs::set_permissions(&p, Permissions::from_mode(0o755)).unwrap();
        }
        // Formal `dsh` wrapper executing real `fake_acp_peer.mjs` ACP protocol!
        let peer = fixture_acp_peer_path();
        let dsh_p = self.bin_dir.join("dsh");
        let wrapper = format!(
            "#!/bin/sh\nexport FAKE_ACP_LOG={}\nexec node {} \"$@\"\n",
            sh_quote(&self.acp_log.to_string_lossy()),
            sh_quote(&peer.to_string_lossy()),
        );
        fs::write(&dsh_p, wrapper).unwrap();
        fs::set_permissions(&dsh_p, Permissions::from_mode(0o755)).unwrap();
    }

    fn seed_default_dual_herdr_and_hc(&self) {
        let my_pid = std::process::id();
        let alpha_cwd = self.proj_alpha.to_string_lossy().into_owned();
        let beta_cwd = self.proj_beta.to_string_lossy().into_owned();
        let hc_cwd = self.proj_hc.to_string_lossy().into_owned();

        let herdr_state = json!({
            "sessions": {
                "alpha": {
                    "name": "alpha",
                    "running": true,
                    "socket_path": self.herdr_alpha_sock,
                    "nextPane": 30,
                    "panes": {
                        "w1:p1": { "pane_id": "w1:p1", "tab_id": "tab-a1", "cwd": alpha_cwd, "fg_name": "claude", "fg_pid": my_pid, "is_dsh": false },
                        "w1:p2": { "pane_id": "w1:p2", "tab_id": "tab-a2", "cwd": alpha_cwd, "fg_name": "codex", "fg_pid": my_pid, "is_dsh": false },
                        "w1:p9": { "pane_id": "w1:p9", "tab_id": "tab-a9", "cwd": alpha_cwd, "fg_name": "agy", "fg_pid": my_pid, "is_dsh": false }
                    },
                    "agents": [
                        {
                            "pane_id": "w1:p1",
                            "name": "alpha-lead",
                            "agent": "claude",
                            "agent_status": "idle",
                            "cwd": alpha_cwd,
                            "tab_id": "tab-a1",
                            "terminal_id": "term_alpha_p1",
                            "state_change_seq": 1,
                            "agent_session": { "agent": "claude", "kind": "id", "source": "herdr:claude", "value": "11111111-aaaa-4444-8888-000000000001" },
                            "tokens": { "name": "alpha-lead", "short": "AlphaLead", "role": "Alpha parent lead", "doing": "coordinating" }
                        },
                        {
                            "pane_id": "w1:p2",
                            "name": "worker",
                            "agent": "codex",
                            "agent_status": "idle",
                            "cwd": alpha_cwd,
                            "tab_id": "tab-a2",
                            "terminal_id": "term_alpha_p2",
                            "state_change_seq": 1,
                            "agent_session": { "agent": "codex", "kind": "id", "source": "herdr:codex", "value": "22222222-aaaa-4444-8888-000000000002" },
                            "tokens": { "name": "worker", "short": "AlphaWork", "role": "Alpha codex worker", "doing": "ready" }
                        },
                        {
                            "pane_id": "w1:p9",
                            "name": "agy-console",
                            "agent": "agy",
                            "agent_status": "idle",
                            "cwd": alpha_cwd,
                            "tab_id": "tab-a9",
                            "terminal_id": "term_alpha_p9",
                            "state_change_seq": 1,
                            "agent_session": { "agent": "antigravity_cli", "kind": "id", "source": "herdr:antigravity_cli", "value": "99999999-aaaa-4444-8888-000000000009" },
                            "tokens": { "name": "agy-console", "short": "AgyConsole", "role": "Herdr AGY console", "doing": "ready" }
                        }
                    ]
                },
                "beta": {
                    "name": "beta",
                    "running": true,
                    "socket_path": self.herdr_beta_sock,
                    "nextPane": 30,
                    "panes": {
                        "w1:p2": { "pane_id": "w1:p2", "tab_id": "tab-b2", "cwd": beta_cwd, "fg_name": "grok", "fg_pid": my_pid, "is_dsh": false }
                    },
                    "agents": [
                        {
                            "pane_id": "w1:p2",
                            "name": "worker",
                            "agent": "grok",
                            "agent_status": "idle",
                            "cwd": beta_cwd,
                            "tab_id": "tab-b2",
                            "terminal_id": "term_beta_p2",
                            "state_change_seq": 1,
                            "agent_session": { "agent": "grok", "kind": "id", "source": "herdr:grok", "value": "33333333-bbbb-4444-8888-000000000003" },
                            "tokens": { "name": "worker", "short": "BetaWork", "role": "Beta grok worker", "doing": "ready" }
                        }
                    ]
                }
            }
        });
        fs::write(
            self.mock_state.join("herdr_state.json"),
            serde_json::to_string_pretty(&herdr_state).unwrap(),
        )
        .unwrap();

        let hc_state = json!({
            "coreId": "core-issue52-1",
            "nextTerm": 20,
            "terms": {
                "t2": {
                    "address": "t2",
                    "name": "worker",
                    "cwd": hc_cwd,
                    "pid": my_pid,
                    "created_ms": 1_700_000_002_000_i64,
                    "turn": 1,
                    "is_dsh": false,
                    "reported": true,
                    "fg_name": "claude",
                    "status": { "app": "claude", "state": "idle" },
                    "labels": {
                        "patmat.name": "worker",
                        "patmat.short": "HcWork",
                        "patmat.role": "HC claude worker"
                    }
                }
            }
        });
        fs::write(
            self.mock_state.join("hc_state.json"),
            serde_json::to_string_pretty(&hc_state).unwrap(),
        )
        .unwrap();
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");

const stateDir = process.env.MOCK_STATE;
const dbPath = path.join(stateDir, "herdr_state.json");
const lockDir = path.join(stateDir, "herdr.lock");
const spyLog = path.join(stateDir, "pane_writes.log");

function acquireLock() {
  for (let i = 0; i < 400; i++) {
    try { fs.mkdirSync(lockDir); return; } catch {
      const waitEnd = Date.now() + 5;
      while (Date.now() < waitEnd) {}
    }
  }
  throw new Error("herdr mock lock timeout");
}
function releaseLock() { try { fs.rmdirSync(lockDir); } catch {} }
function load() { return JSON.parse(fs.readFileSync(dbPath, "utf8")); }
function save(db) {
  const tmp = dbPath + "." + process.pid + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, dbPath);
}
function withDb(fn) {
  acquireLock();
  try {
    const db = load();
    const res = fn(db);
    save(db);
    return res;
  } finally {
    releaseLock();
  }
}
function isAlive(pid) {
  if (!pid || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch { return false; }
}
function safeKey(s) { return String(s).replace(/[^a-zA-Z0-9_-]/g, "_"); }

let args = process.argv.slice(2);
let sock = process.env.HERDR_SOCKET_PATH || "";
if (args[0] === "--socket") {
  sock = args[1] || "";
  args = args.slice(2);
}
fs.appendFileSync(path.join(stateDir, "herdr.log"), JSON.stringify({ sock, args }) + "\n");

if (args[0] === "--version") {
  process.stdout.write("herdr 0.9.5-mock\n");
  process.exit(0);
}
if (fs.existsSync(path.join(stateDir, "herdr_unreachable"))) {
  process.stderr.write(JSON.stringify({ error: { code: "unavailable", message: "herdr temporarily unreachable" } }) + "\n");
  process.exit(1);
}

function findSessionKey(db) {
  if (sock) {
    for (const [k, s] of Object.entries(db.sessions)) {
      if (s.socket_path === sock || k === sock) return k;
    }
  }
  return Object.keys(db.sessions)[0];
}

if (args[0] === "session" && args[1] === "list") {
  const db = load();
  const list = Object.values(db.sessions).map((s) => ({
    name: s.name,
    socket_path: s.socket_path,
    running: s.running !== false,
  }));
  process.stdout.write(JSON.stringify({ sessions: list }) + "\n");
  process.exit(0);
}

const initDb = load();
const sessKey = findSessionKey(initDb);
if (fs.existsSync(path.join(stateDir, `session_unreachable_${sessKey}`))) {
  process.stderr.write(JSON.stringify({ error: { code: "unavailable", message: `session ${sessKey} unreachable` } }) + "\n");
  process.exit(1);
}

if (args[0] === "workspace" && args[1] === "list") {
  process.stdout.write(JSON.stringify({ result: { workspaces: [{ workspace_id: `ws-${sessKey}`, focused: true }] } }) + "\n");
  process.exit(0);
}

if ((args[0] === "workspace" || args[0] === "tab") && args[1] === "create") {
  let cwd = "/tmp";
  for (let i = 2; i < args.length; i++) {
    if (args[i] === "--cwd" && args[i + 1]) { cwd = args[i + 1]; i++; }
  }
  const out = withDb((db) => {
    const s = db.sessions[sessKey];
    const num = s.nextPane++;
    const paneId = `w1:p${num}`;
    const tabId = `tab-${sessKey}-${num}`;
    s.panes[paneId] = { pane_id: paneId, tab_id: tabId, cwd, fg_name: "zsh", fg_pid: 0, is_dsh: false };
    return { tabId, paneId };
  });
  process.stdout.write(JSON.stringify({
    result: {
      workspace: { workspace_id: `ws-${sessKey}` },
      tab: { tab_id: out.tabId },
      root_pane: { pane_id: out.paneId }
    }
  }) + "\n");
  process.exit(0);
}

if (args[0] === "tab" && args[1] === "get") {
  process.stdout.write(JSON.stringify({ result: { tab: { tab_id: args[2], pane_count: 1 } } }) + "\n");
  process.exit(0);
}

if (args[0] === "tab" && args[1] === "rename") {
  process.stdout.write(JSON.stringify({ result: { ok: true } }) + "\n");
  process.exit(0);
}

if ((args[0] === "pane" || args[0] === "tab") && args[1] === "close") {
  const id = args[2];
  fs.appendFileSync(path.join(stateDir, "herdr_closes.log"), JSON.stringify({ sess: sessKey, kind: args[0], id }) + "\n");
  withDb((db) => {
    const s = db.sessions[sessKey];
    if (args[0] === "pane") {
      delete s.panes[id];
      s.agents = s.agents.filter((a) => a.pane_id !== id);
    } else {
      for (const [pid, p] of Object.entries(s.panes)) {
        if (p.tab_id === id) delete s.panes[pid];
      }
      s.agents = s.agents.filter((a) => a.tab_id !== id);
    }
  });
  process.stdout.write(JSON.stringify({ result: { ok: true } }) + "\n");
  process.exit(0);
}

if (args[0] === "pane" && args[1] === "get") {
  process.stdout.write(JSON.stringify({ result: { pane: { pane_id: args[2] || "w1:p1", workspace_id: `ws-${sessKey}` } } }) + "\n");
  process.exit(0);
}

if (args[0] === "pane" && args[1] === "run") {
  const paneId = args[2];
  const cmdStr = args.slice(3).join(" ");
  const child = spawn("/bin/sh", ["-c", `exec ${cmdStr}`], {
    detached: true,
    stdio: "ignore",
    env: process.env,
  });
  child.unref();
  withDb((db) => {
    const s = db.sessions[sessKey];
    const prev = s.panes[paneId] || { pane_id: paneId, tab_id: null, cwd: "/tmp" };
    s.panes[paneId] = { ...prev, fg_name: "patmat-rs", fg_pid: child.pid, is_dsh: true };
  });
  process.stdout.write(JSON.stringify({ ok: true, pid: child.pid }) + "\n");
  process.exit(0);
}

if (args[0] === "pane" && args[1] === "process-info") {
  const idx = args.indexOf("--pane");
  const paneId = idx >= 0 ? args[idx + 1] : "";
  const db = load();
  const s = db.sessions[sessKey];
  const p = s.panes[paneId];
  if (!p) {
    process.stderr.write(`{"error":"pane_not_found"}\n`);
    process.exit(1);
  }
  const alive = isAlive(p.fg_pid);
  const fg = alive ? [{ name: p.fg_name, pid: p.fg_pid }] : [{ name: "zsh", pid: process.pid }];
  process.stdout.write(JSON.stringify({
    id: "cli:pane:process_info",
    result: {
      process_info: { pane_id: paneId, foreground_processes: fg, shell_pid: process.pid },
      type: "pane_process_info"
    }
  }) + "\n");
  process.exit(0);
}

if (args[0] === "pane" && args[1] === "report-metadata") {
  const paneId = args[2];
  withDb((db) => {
    const s = db.sessions[sessKey];
    const ag = s.agents.find((a) => a.pane_id === paneId);
    if (!ag) return;
    ag.tokens = ag.tokens || {};
    for (let i = 3; i < args.length; i++) {
      if (args[i] === "--token" && args[i + 1]) {
        const kv = args[i + 1];
        const eq = kv.indexOf("=");
        if (eq > 0) ag.tokens[kv.slice(0, eq)] = kv.slice(eq + 1);
        i++;
      } else if (args[i] === "--clear-token" && args[i + 1]) {
        delete ag.tokens[args[i + 1]];
        i++;
      } else if (args[i] === "--source" || args[i] === "--ttl-ms") {
        i++;
      }
    }
  });
  process.stdout.write(JSON.stringify({ result: { ok: true } }) + "\n");
  process.exit(0);
}

if (args[0] === "agent") {
  const sub = args[1];
  if (sub === "list") {
    const db = load();
    process.stdout.write(JSON.stringify({ result: { agents: db.sessions[sessKey].agents } }) + "\n");
    process.exit(0);
  }
  if (sub === "get") {
    const target = args[2];
    const db = load();
    const ag = db.sessions[sessKey].agents.find((a) => a.pane_id === target || a.name === target);
    if (!ag) {
      process.stderr.write(JSON.stringify({ error: { code: "not_found", message: `no agent ${target}` } }) + "\n");
      process.exit(1);
    }
    process.stdout.write(JSON.stringify({ result: { agent: ag } }) + "\n");
    process.exit(0);
  }
  if (sub === "rename") {
    const target = args[2];
    const newName = args[3];
    withDb((db) => {
      const s = db.sessions[sessKey];
      const ag = s.agents.find((a) => a.pane_id === target || a.name === target);
      if (ag) {
        ag.name = newName;
        ag.tokens = ag.tokens || {};
        ag.tokens.name = newName;
      }
    });
    process.stdout.write(JSON.stringify({ result: { ok: true } }) + "\n");
    process.exit(0);
  }
  if (sub === "start") {
    const name = args[2];
    let kind = "codex";
    let pane = "";
    for (let i = 3; i < args.length; i++) {
      if (args[i] === "--kind" && args[i + 1]) { kind = args[i + 1]; i++; }
      else if (args[i] === "--pane" && args[i + 1]) { pane = args[i + 1]; i++; }
      else if (args[i] === "--") break;
    }
    withDb((db) => {
      const s = db.sessions[sessKey];
      const paneRec = s.panes[pane] || { tab_id: `tab-${sessKey}-${pane}`, cwd: "/tmp" };
      const sidHintPath = path.join(stateDir, `next_sid_${kind}.txt`);
      let sid = `sess-${sessKey}-${safeKey(pane)}-${kind}-${Date.now()}`;
      if (fs.existsSync(sidHintPath)) {
        sid = fs.readFileSync(sidHintPath, "utf8").trim();
        fs.unlinkSync(sidHintPath);
      }
      const sessAgent = kind === "agy" ? "antigravity_cli" : kind;
      s.agents.push({
        pane_id: pane,
        name,
        agent: kind,
        agent_status: "idle",
        cwd: paneRec.cwd || "/tmp",
        tab_id: paneRec.tab_id,
        terminal_id: `term_${sessKey}_${pane}_${sid}`,
        state_change_seq: 1,
        agent_session: {
          agent: sessAgent,
          kind: "id",
          source: `herdr:${sessAgent}`,
          value: sid,
        },
        tokens: { name, short: name },
      });
    });
    process.stdout.write(JSON.stringify({ result: { ok: true } }) + "\n");
    process.exit(0);
  }
  if (sub === "read") {
    const target = args[2];
    const db = load();
    const s = db.sessions[sessKey];
    const p = s.panes[target];
    if (p && p.is_dsh) {
      fs.appendFileSync(spyLog, JSON.stringify({ host: "herdr", sess: sessKey, op: "agent_read", args }) + "\n");
      process.stderr.write(`{"error":"forbidden_dsh_read_screen"}\n`);
      process.exit(99);
    }
    const ag = s.agents.find((a) => a.pane_id === target || a.name === target);
    const pane = ag ? ag.pane_id : target;
    fs.appendFileSync(path.join(stateDir, "herdr_reads.log"), `${sessKey}:${pane}\n`);
    const sk = safeKey(pane);
    const f1 = path.join(stateDir, `screen_${sessKey}_${sk}.txt`);
    const f2 = path.join(stateDir, `screen_${sk}.txt`);
    let content = "\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n  ? for shortcuts\n";
    if (fs.existsSync(f1)) content = fs.readFileSync(f1, "utf8");
    else if (fs.existsSync(f2)) content = fs.readFileSync(f2, "utf8");
    let linesLimit = null;
    for (let i = 3; i < args.length; i++) {
      if (args[i] === "--lines" && args[i + 1]) { linesLimit = Number(args[i + 1]); i++; }
    }
    if (linesLimit && linesLimit > 0) {
      const parts = content.split("\n");
      content = parts.slice(-linesLimit).join("\n");
    }
    process.stdout.write(content);
    process.exit(0);
  }
  if (sub === "prompt") {
    const target = args[2];
    const text = args[3] || "";
    const db0 = load();
    const s0 = db0.sessions[sessKey];
    const p0 = s0.panes[target];
    if (p0 && p0.is_dsh) {
      fs.appendFileSync(spyLog, JSON.stringify({ host: "herdr", sess: sessKey, op: "agent_prompt", args }) + "\n");
      process.stderr.write(`{"error":"forbidden_pane_input"}\n`);
      process.exit(99);
    }
    const res = withDb((db) => {
      const s = db.sessions[sessKey];
      const ag = s.agents.find((a) => a.pane_id === target || a.name === target);
      const pane = ag ? ag.pane_id : target;
      const sk = safeKey(pane);
      if (ag && ag.agent_status === "blocked") {
        return { err: { code: "agent_blocked", message: "blocked" } };
      }
      const stallFile = path.join(stateDir, `prompt_stalled_once_${sessKey}_${sk}`);
      if (fs.existsSync(stallFile)) {
        fs.unlinkSync(stallFile);
        if (ag) ag.state_change_seq = (ag.state_change_seq || 1) + 1;
        return { err: { code: "agent_prompt_stalled", message: "stalled" } };
      }
      fs.appendFileSync(
        path.join(stateDir, "herdr_deliveries.jsonl"),
        JSON.stringify({ session: sessKey, pane, text }) + "\n"
      );
      if (ag) {
        ag.state_change_seq = (ag.state_change_seq || 1) + 1;
        const keepIdle = fs.existsSync(path.join(stateDir, `stay_idle_${sessKey}_${sk}`));
        ag.agent_status = keepIdle ? "idle" : "working";
      }
      return { ok: true, status: ag ? ag.agent_status : "working" };
    });
    if (res.err) {
      process.stderr.write(JSON.stringify({ error: res.err }) + "\n");
      process.exit(1);
    }
    process.stdout.write(JSON.stringify({ result: { ok: true, agent_status: res.status } }) + "\n");
    process.exit(0);
  }
  if (sub === "send-keys") {
    const target = args[2];
    const keys = args.slice(3).join(" ");
    const db0 = load();
    const s0 = db0.sessions[sessKey];
    const p0 = s0.panes[target];
    if (p0 && p0.is_dsh) {
      fs.appendFileSync(spyLog, JSON.stringify({ host: "herdr", sess: sessKey, op: "send_keys", args }) + "\n");
      process.stderr.write(`{"error":"forbidden_pane_input"}\n`);
      process.exit(99);
    }
    const sk = safeKey(target);
    if (keys === "ctrl+c") {
      fs.appendFileSync(path.join(stateDir, "herdr_interrupts.log"), `${sessKey}:${target} ${keys}\n`);
      if (!fs.existsSync(path.join(stateDir, `interrupt_stay_working_${sessKey}_${sk}`))) {
        withDb((db) => {
          const ag = db.sessions[sessKey].agents.find((a) => a.pane_id === target);
          if (ag) {
            ag.agent_status = "idle";
            ag.state_change_seq = (ag.state_change_seq || 1) + 1;
          }
        });
      }
      process.stdout.write(JSON.stringify({ result: { ok: true } }) + "\n");
      process.exit(0);
    }
    fs.appendFileSync(path.join(stateDir, "herdr_dialog_keys.log"), `${sessKey}:${target} ${keys}\n`);
    const scrAfter = path.join(stateDir, `screen_after_keys_${sessKey}_${sk}.txt`);
    if (fs.existsSync(scrAfter)) {
      fs.copyFileSync(scrAfter, path.join(stateDir, `screen_${sessKey}_${sk}.txt`));
      fs.unlinkSync(scrAfter);
    }
    const stAfter = path.join(stateDir, `status_after_keys_${sessKey}_${sk}`);
    if (fs.existsSync(stAfter)) {
      const nextSt = fs.readFileSync(stAfter, "utf8").trim();
      fs.unlinkSync(stAfter);
      withDb((db) => {
        const ag = db.sessions[sessKey].agents.find((a) => a.pane_id === target);
        if (ag) {
          ag.agent_status = nextSt;
          ag.state_change_seq = (ag.state_change_seq || 1) + 1;
        }
      });
    }
    process.stdout.write(JSON.stringify({ result: { ok: true } }) + "\n");
    process.exit(0);
  }
}

process.stdout.write("{}\n");
"#;
        let p = self.bin_dir.join("herdr");
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, Permissions::from_mode(0o755)).unwrap();
    }

    fn install_mock_hc(&self) {
        let script = r#"#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");

const stateDir = process.env.MOCK_STATE;
const dbPath = path.join(stateDir, "hc_state.json");
const lockDir = path.join(stateDir, "hc.lock");
const spyLog = path.join(stateDir, "pane_writes.log");

function acquireLock() {
  for (let i = 0; i < 400; i++) {
    try { fs.mkdirSync(lockDir); return; } catch {
      const waitEnd = Date.now() + 5;
      while (Date.now() < waitEnd) {}
    }
  }
  throw new Error("hc mock lock timeout");
}
function releaseLock() { try { fs.rmdirSync(lockDir); } catch {} }
function load() { return JSON.parse(fs.readFileSync(dbPath, "utf8")); }
function save(db) {
  const tmp = dbPath + "." + process.pid + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, dbPath);
}
function withDb(fn) {
  acquireLock();
  try {
    const db = load();
    const res = fn(db);
    save(db);
    return res;
  } finally {
    releaseLock();
  }
}
function isAlive(pid) {
  if (!pid || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch { return false; }
}
function projectTerm(t) {
  const alive = t.force_exited ? false : (t.is_dsh ? isAlive(t.pid) : true);
  return {
    address: t.address,
    name: t.name,
    state: alive ? "live" : "exited",
    reported: !!t.reported,
    turn: t.turn || 1,
    pid: t.pid,
    created_ms: t.created_ms,
    cwd: t.cwd,
    status: t.status || null,
    labels: t.labels || {},
    program: { name: t.fg_name || "claude", pid: t.pid },
    foreground: alive ? { name: t.fg_name || "claude", pid: t.pid, cwd: t.cwd } : null,
  };
}

const args = process.argv.slice(2);
fs.appendFileSync(path.join(stateDir, "hc.log"), JSON.stringify(args) + "\n");

if (args[0] === "--version") {
  process.stdout.write("hc 0.1.23-mock\n");
  process.exit(0);
}
if (fs.existsSync(path.join(stateDir, "hc_unreachable"))) {
  process.stderr.write(JSON.stringify({ error: { kind: "unavailable", message: "hc temporarily unreachable" } }) + "\n");
  process.exit(1);
}
if (args[0] === "server" && args[1] === "status") {
  const db = load();
  process.stdout.write(JSON.stringify({ core: { id: db.coreId } }) + "\n");
  process.exit(0);
}
if (args[0] === "connect") {
  const raw = fs.readFileSync(0, "utf8");
  let method = "terminal.list";
  let params = {};
  try { const j = JSON.parse(raw); method = j.method || method; params = j.params || {}; } catch {}
  const db = load();
  if (method === "terminal.get") {
    const t = db.terms[params.address];
    if (!t) {
      process.stderr.write(JSON.stringify({ error: { kind: "not_found", message: "not found" } }) + "\n");
      process.exit(1);
    }
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { terminal: projectTerm(t) } }) + "\n");
  } else {
    const terms = Object.values(db.terms).map(projectTerm);
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { terminals: terms } }) + "\n");
  }
  process.exit(0);
}
if (args[0] === "list") {
  const db = load();
  const terms = Object.values(db.terms).map(projectTerm);
  process.stdout.write(JSON.stringify({ result: { terminals: terms } }) + "\n");
  process.exit(0);
}
if (args[0] === "get") {
  const addr = args[args.length - 1];
  const db = load();
  const t = db.terms[addr] || Object.values(db.terms).find((x) => x.name === addr || (x.labels && x.labels["patmat.name"] === addr));
  if (!t) {
    process.stderr.write(JSON.stringify({ error: { kind: "not_found", message: `no terminal ${addr}` } }) + "\n");
    process.exit(1);
  }
  process.stdout.write(JSON.stringify(projectTerm(t)) + "\n");
  process.exit(0);
}
if (args[0] === "run") {
  const sep = args.indexOf("--");
  const argv = sep >= 0 ? args.slice(sep + 1) : [];
  let name = "term";
  let cwd = "/tmp";
  const labels = {};
  for (let i = 1; i < (sep >= 0 ? sep : args.length); i++) {
    if (args[i] === "--name" && args[i + 1]) { name = args[i + 1]; i++; }
    else if (args[i] === "--cwd" && args[i + 1]) { cwd = args[i + 1]; i++; }
    else if (args[i] === "--label" && args[i + 1]) {
      const kv = args[i + 1];
      const eq = kv.indexOf("=");
      if (eq > 0) labels[kv.slice(0, eq)] = kv.slice(eq + 1);
      i++;
    }
  }
  const progBase = path.basename(argv[0] || "claude");
  const isBridge = argv.includes("dsh-bridge");
  let pid = process.pid;
  if (isBridge) {
    const child = spawn(argv[0], argv.slice(1), {
      cwd,
      detached: true,
      stdio: "ignore",
      env: process.env,
    });
    child.unref();
    pid = child.pid;
  }
  const out = withDb((db) => {
    const num = db.nextTerm++;
    const addr = `t${num}`;
    const createdMs = Date.now();
    db.terms[addr] = {
      address: addr,
      name,
      cwd,
      pid: isBridge ? pid : 5000 + num,
      created_ms: createdMs,
      turn: 1,
      is_dsh: isBridge,
      reported: !isBridge,
      fg_name: isBridge ? "patmat-rs" : progBase,
      status: isBridge ? null : { app: progBase, state: "idle" },
      labels,
    };
    return { addr, pid: db.terms[addr].pid, createdMs };
  });
  process.stdout.write(JSON.stringify({
    address: out.addr,
    agent: progBase,
    cwd,
    state: "live",
    turn: 0,
    pid: out.pid,
    created_ms: out.createdMs,
  }) + "\n");
  process.exit(0);
}
if (args[0] === "label") {
  const addr = args[1];
  withDb((db) => {
    const t = db.terms[addr];
    if (!t) return;
    t.labels = t.labels || {};
    for (let i = 2; i < args.length; i++) {
      if (args[i] === "--json") continue;
      const eq = args[i].indexOf("=");
      if (eq > 0) {
        const k = args[i].slice(0, eq);
        const v = args[i].slice(eq + 1);
        t.labels[k] = v;
        if (k === "patmat.name") t.name = v;
      }
    }
  });
  process.stdout.write(JSON.stringify({ ok: true }) + "\n");
  process.exit(0);
}
if (args[0] === "read") {
  const addr = args[1];
  const db = load();
  const t = db.terms[addr];
  if (t && t.is_dsh) {
    fs.appendFileSync(spyLog, JSON.stringify({ host: "hc", op: "read", args }) + "\n");
    process.stderr.write(`{"error":"forbidden_dsh_read_screen"}\n`);
    process.exit(99);
  }
  fs.appendFileSync(path.join(stateDir, "hc_reads.log"), `${addr}\n`);
  const f = path.join(stateDir, `hc_screen_${addr}.txt`);
  let content = "› Ask anything...\n";
  if (fs.existsSync(f)) content = fs.readFileSync(f, "utf8");
  process.stdout.write(content);
  process.exit(0);
}
if (args[0] === "send") {
  const addr = args[1];
  const text = args[2] || "";
  const db0 = load();
  const t0 = db0.terms[addr];
  if (t0 && t0.is_dsh) {
    fs.appendFileSync(spyLog, JSON.stringify({ host: "hc", op: "send", args }) + "\n");
    process.stderr.write(`{"error":"forbidden_pane_input"}\n`);
    process.exit(99);
  }
  const stallFile = path.join(stateDir, `hc_send_unknown_once_${addr}`);
  if (fs.existsSync(stallFile)) {
    fs.unlinkSync(stallFile);
    process.stdout.write(JSON.stringify({ started: false }) + "\n");
    process.exit(0);
  }
  fs.appendFileSync(
    path.join(stateDir, "hc_deliveries.jsonl"),
    JSON.stringify({ addr, text }) + "\n"
  );
  withDb((db) => {
    const t = db.terms[addr];
    if (t) {
      t.turn = (t.turn || 1) + 1;
      t.status = t.status || { app: t.fg_name || "claude", state: "working" };
      t.status.state = "working";
    }
  });
  process.stdout.write(JSON.stringify({ started: true }) + "\n");
  process.exit(0);
}
if (args[0] === "interrupt") {
  const addr = args[1];
  fs.appendFileSync(path.join(stateDir, "hc_interrupts.log"), `${addr}\n`);
  withDb((db) => {
    const t = db.terms[addr];
    if (t && t.status) {
      t.status.state = "idle";
      t.turn = (t.turn || 1) + 1;
    }
  });
  process.stdout.write(JSON.stringify({ key: "ctrl+c", outcome: "stopped" }) + "\n");
  process.exit(0);
}
if (args[0] === "keys") {
  const addr = args[1];
  const db0 = load();
  const t0 = db0.terms[addr];
  if (t0 && t0.is_dsh) {
    fs.appendFileSync(spyLog, JSON.stringify({ host: "hc", op: "keys", args }) + "\n");
    process.stderr.write(`{"error":"forbidden_pane_input"}\n`);
    process.exit(99);
  }
  fs.appendFileSync(path.join(stateDir, "hc_dialog_keys.log"), `${addr} ${args.slice(2).join(" ")}\n`);
  const scrAfter = path.join(stateDir, `hc_screen_after_keys_${addr}.txt`);
  if (fs.existsSync(scrAfter)) {
    fs.copyFileSync(scrAfter, path.join(stateDir, `hc_screen_${addr}.txt`));
    fs.unlinkSync(scrAfter);
  }
  const stAfter = path.join(stateDir, `hc_status_after_keys_${addr}`);
  if (fs.existsSync(stAfter)) {
    const nextSt = fs.readFileSync(stAfter, "utf8").trim();
    fs.unlinkSync(stAfter);
    withDb((db) => {
      const t = db.terms[addr];
      if (t && t.status) {
        t.status.state = nextSt;
        t.turn = (t.turn || 1) + 1;
      }
    });
  }
  process.stdout.write(JSON.stringify({ ok: true }) + "\n");
  process.exit(0);
}
if (args[0] === "kill") {
  const addr = args[1];
  fs.appendFileSync(path.join(stateDir, "hc_closes.log"), JSON.stringify({ op: "kill", addr }) + "\n");
  withDb((db) => {
    const t = db.terms[addr];
    if (t) {
      if (t.is_dsh && isAlive(t.pid)) {
        try { process.kill(t.pid, "SIGTERM"); } catch {}
      }
      t.force_exited = true;
    }
  });
  process.stdout.write(JSON.stringify({ ok: true }) + "\n");
  process.exit(0);
}
if (args[0] === "rm") {
  const addr = args[1];
  fs.appendFileSync(path.join(stateDir, "hc_closes.log"), JSON.stringify({ op: "rm", addr }) + "\n");
  withDb((db) => { delete db.terms[addr]; });
  process.stdout.write(JSON.stringify({ ok: true }) + "\n");
  process.exit(0);
}
process.stdout.write("{}\n");
"#;
        let p = self.bin_dir.join("hc");
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, Permissions::from_mode(0o755)).unwrap();
    }

    // --- State mutation helpers for deterministic orchestration ---

    fn mutate_herdr_state(&self, f: impl FnOnce(&mut Value)) {
        let p = self.mock_state.join("herdr_state.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        f(&mut doc);
        let tmp = self.mock_state.join("herdr_state.rust.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        fs::rename(&tmp, &p).unwrap();
    }

    fn mutate_hc_state(&self, f: impl FnOnce(&mut Value)) {
        let p = self.mock_state.join("hc_state.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        f(&mut doc);
        let tmp = self.mock_state.join("hc_state.rust.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        fs::rename(&tmp, &p).unwrap();
    }

    fn set_herdr_status(&self, sess: &str, pane: &str, status: &str) {
        self.mutate_herdr_state(|doc| {
            for a in doc["sessions"][sess]["agents"].as_array_mut().unwrap() {
                if a["pane_id"] == pane {
                    a["agent_status"] = json!(status);
                    a["state_change_seq"] = json!(a["state_change_seq"].as_i64().unwrap_or(1) + 1);
                }
            }
        });
    }

    fn remove_herdr_agent(&self, sess: &str, pane: &str) {
        self.mutate_herdr_state(|doc| {
            let arr = doc["sessions"][sess]["agents"].as_array_mut().unwrap();
            arr.retain(|a| a["pane_id"] != pane);
            if let Some(obj) = doc["sessions"][sess]["panes"].as_object_mut() {
                obj.remove(pane);
            }
        });
    }

    fn set_herdr_screen(&self, sess: &str, pane: &str, text: &str) {
        let key = pane.replace(':', "_");
        fs::write(
            self.mock_state.join(format!("screen_{sess}_{key}.txt")),
            text,
        )
        .unwrap();
    }

    fn set_herdr_after_keys(&self, sess: &str, pane: &str, screen_text: &str, status: &str) {
        let key = pane.replace(':', "_");
        fs::write(
            self.mock_state
                .join(format!("screen_after_keys_{sess}_{key}.txt")),
            screen_text,
        )
        .unwrap();
        fs::write(
            self.mock_state
                .join(format!("status_after_keys_{sess}_{key}")),
            status,
        )
        .unwrap();
    }

    fn arm_herdr_stalled_once(&self, sess: &str, pane: &str) {
        let key = pane.replace(':', "_");
        fs::write(
            self.mock_state
                .join(format!("prompt_stalled_once_{sess}_{key}")),
            "1",
        )
        .unwrap();
    }

    fn set_hc_status(&self, addr: &str, status: &str) {
        self.mutate_hc_state(|doc| {
            if let Some(t) = doc["terms"].get_mut(addr) {
                t["status"]["state"] = json!(status);
                t["turn"] = json!(t["turn"].as_i64().unwrap_or(1) + 1);
            }
        });
    }

    fn set_hc_screen(&self, addr: &str, text: &str) {
        fs::write(self.mock_state.join(format!("hc_screen_{addr}.txt")), text).unwrap();
    }

    fn set_hc_after_keys(&self, addr: &str, screen_text: &str, status: &str) {
        fs::write(
            self.mock_state
                .join(format!("hc_screen_after_keys_{addr}.txt")),
            screen_text,
        )
        .unwrap();
        fs::write(
            self.mock_state.join(format!("hc_status_after_keys_{addr}")),
            status,
        )
        .unwrap();
    }

    fn arm_hc_unknown_once(&self, addr: &str) {
        fs::write(
            self.mock_state.join(format!("hc_send_unknown_once_{addr}")),
            "1",
        )
        .unwrap();
    }

    fn herdr_deliveries(&self) -> Vec<Value> {
        fs::read_to_string(self.mock_state.join("herdr_deliveries.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect()
    }

    #[allow(dead_code)]
    fn hc_deliveries(&self) -> Vec<Value> {
        fs::read_to_string(self.mock_state.join("hc_deliveries.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect()
    }

    fn pane_write_spy_count(&self) -> usize {
        fs::read_to_string(&self.pane_write_spy_log)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count()
    }

    fn set_next_sid(&self, kind: &str, sid: &str) {
        fs::write(self.mock_state.join(format!("next_sid_{kind}.txt")), sid).unwrap();
    }

    // --- Real-schema transcript writers for Codex, AGY, Claude, Grok ---

    fn append_jsonl(&self, path: &Path, val: &Value) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(f, "{val}").unwrap();
        f.sync_all().unwrap();
    }

    fn write_codex_turn(
        &self,
        sid: &str,
        cwd: &Path,
        turn_id: &str,
        marker: &str,
        final_answer: &str,
    ) {
        let p = self
            .codex_home
            .join(format!("sessions/2026/12/18/rollout-{sid}.jsonl"));
        if !p.exists() {
            self.append_jsonl(
                &p,
                &json!({
                    "timestamp": "2026-12-18T00:00:00.000Z",
                    "type": "session_meta",
                    "payload": {
                        "id": sid,
                        "timestamp": "2026-12-18T00:00:00.000Z",
                        "cwd": cwd.display().to_string(),
                        "originator": "codex_cli_rs",
                        "cli_version": "0.177.3"
                    }
                }),
            );
        }
        self.append_jsonl(
            &p,
            &json!({
                "timestamp": "2026-12-18T00:01:00.000Z",
                "type": "event_msg",
                "payload": { "type": "task_started", "turn_id": turn_id }
            }),
        );
        self.append_jsonl(
            &p,
            &json!({
                "timestamp": "2026-12-18T00:01:01.000Z",
                "type": "event_msg",
                "payload": { "type": "user_message", "message": format!("{marker} work") }
            }),
        );
        self.append_jsonl(
            &p,
            &json!({
                "timestamp": "2026-12-18T00:01:03.000Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "phase": "final_answer",
                    "content": [{ "type": "output_text", "text": final_answer }]
                }
            }),
        );
        self.append_jsonl(
            &p,
            &json!({
                "timestamp": "2026-12-18T00:01:04.000Z",
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": turn_id,
                    "last_agent_message": final_answer
                }
            }),
        );
    }

    fn write_agy_turn(&self, sid: &str, step_base: u64, marker: &str, final_answer: &str) {
        let p = self
            .agy_data_dir
            .join("brain")
            .join(sid)
            .join(".system_generated/logs/transcript_full.jsonl");
        self.append_jsonl(
            &p,
            &json!({
                "step_index": step_base,
                "type": "USER_INPUT",
                "status": "DONE",
                "source": "USER_EXPLICIT",
                "created_at": "2026-12-18T00:01:00.000Z",
                "content": format!("{marker} agy task")
            }),
        );
        self.append_jsonl(
            &p,
            &json!({
                "step_index": step_base + 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "source": "MODEL",
                "created_at": "2026-12-18T00:01:02.000Z",
                "content": final_answer
            }),
        );
    }

    fn write_claude_turn(
        &self,
        sid: &str,
        cwd: &Path,
        msg_id: &str,
        marker: &str,
        final_answer: &str,
        is_api_error: bool,
    ) {
        let slug = cwd.to_string_lossy().replace('/', "-");
        let p = self
            .claude_config_dir
            .join("projects")
            .join(slug)
            .join(format!("{sid}.jsonl"));
        self.append_jsonl(
            &p,
            &json!({
                "type": "user",
                "sessionId": sid,
                "cwd": cwd.display().to_string(),
                "isSidechain": false,
                "uuid": format!("u-{msg_id}"),
                "timestamp": "2026-12-18T00:01:00.000Z",
                "message": { "role": "user", "content": format!("{marker} claude task") }
            }),
        );
        if is_api_error {
            self.append_jsonl(
                &p,
                &json!({
                    "type": "assistant",
                    "sessionId": sid,
                    "isSidechain": false,
                    "isApiErrorMessage": true,
                    "error": "server_error",
                    "uuid": format!("a-{msg_id}"),
                    "timestamp": "2026-12-18T00:01:02.000Z",
                    "message": {
                        "id": msg_id,
                        "role": "assistant",
                        "stop_reason": "end_turn",
                        "content": [{ "type": "text", "text": final_answer }]
                    }
                }),
            );
        } else {
            self.append_jsonl(
                &p,
                &json!({
                    "type": "assistant",
                    "sessionId": sid,
                    "isSidechain": false,
                    "uuid": format!("a-{msg_id}"),
                    "timestamp": "2026-12-18T00:01:02.000Z",
                    "message": {
                        "id": msg_id,
                        "role": "assistant",
                        "stop_reason": "end_turn",
                        "content": [{ "type": "text", "text": final_answer }]
                    }
                }),
            );
        }
        self.append_jsonl(
            &p,
            &json!({
                "type": "system",
                "subtype": "turn_duration",
                "sessionId": sid,
                "durationMs": 1250
            }),
        );
    }

    fn write_grok_turn(&self, sid: &str, cwd: &Path, marker: &str, final_answer: &str) {
        let dir = self.grok_home.join("sessions/encoded-ws").join(sid);
        fs::create_dir_all(&dir).unwrap();
        let summary_path = dir.join("summary.json");
        if !summary_path.exists() {
            fs::write(
                &summary_path,
                json!({
                    "info": {
                        "id": sid,
                        "cwd": cwd.display().to_string(),
                        "created_at": "2026-12-18T00:00:00Z",
                        "updated_at": "2026-12-18T00:01:00Z"
                    },
                    "session_kind": "primary",
                    "chat_format_version": 1
                })
                .to_string(),
            )
            .unwrap();
        }
        let hist = dir.join("chat_history.jsonl");
        self.append_jsonl(
            &hist,
            &json!({
                "type": "user",
                "content": [{ "type": "text", "text": format!("{marker} grok task") }]
            }),
        );
        self.append_jsonl(
            &hist,
            &json!({
                "type": "assistant",
                "content": final_answer
            }),
        );
    }

    fn stop_daemon(&self) {
        let _ = self.run_manage(&["daemon", "stop"], None);
        let deadline = Instant::now() + Duration::from_secs(4);
        while self.socket_path.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for AcceptanceSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

// ===========================================================================
// AC1: 6 Entry Surfaces × All 13 Management Operations
// ===========================================================================

fn exercise_all_13_ops_via_desktop_mcp(
    sb: &AcceptanceSandbox,
    client_id: &str,
    tag: &str,
    target_host: &str,
    target_session: Option<&str>,
    meta: Option<Value>,
) {
    let mut mcp = sb.spawn_manage_mcp(client_id);

    // Verify all 13 management tools exposed when upgraded to `full`.
    let tools = mcp.tools_list();
    assert_eq!(
        tools.len(),
        13,
        "{client_id} must expose strictly 13 management tools, got {tools:?}"
    );
    for expected in ALL_13_MANAGEMENT_TOOLS {
        assert!(
            tools.iter().any(|t| t == expected),
            "{client_id} missing tool {expected} in {tools:?}"
        );
    }

    // 1. list_agents
    let listed = mcp.call_ok("list_agents", json!({}), meta.clone());
    assert!(
        listed["agents"].as_array().unwrap().len() >= 3,
        "{client_id} list_agents should discover dual-herdr + hc targets: {listed}"
    );

    // 2. start_agent (independent Main Agent — zero sub-agent quota/relation)
    let agent_name = format!("e52-{tag}");
    let mut start_args = json!({
        "host": target_host,
        "kind": "codex",
        "cwd": sb.proj_alpha.display().to_string(),
        "full_name": agent_name,
        "role": format!("AC1 {tag} target"),
        "no_prompt": true
    });
    if let Some(sess) = target_session {
        start_args["session"] = json!(sess);
    }
    let started = mcp.call_ok("start_agent", start_args, meta.clone());
    let inst_id = started["instance_id"].as_str().unwrap().to_string();
    let pane_id = started["pane_id"].as_str().unwrap().to_string();
    let addr = started["address"].as_str().unwrap().to_string();
    assert!(
        inst_id.starts_with("i_"),
        "{client_id} start_agent inst_id={inst_id}"
    );

    // 3. rename_agent
    let renamed_name = format!("e52-{tag}-ren");
    let renamed = mcp.call_ok(
        "rename_agent",
        json!({ "to": format!("instance:{inst_id}"), "full_name": renamed_name, "name": format!("R-{tag}") }),
        meta.clone(),
    );
    assert_eq!(renamed["instance_id"], inst_id);
    assert_eq!(renamed["full_name"], renamed_name);
    let renamed_addr = renamed["address"].as_str().unwrap().to_string();
    assert_ne!(renamed_addr, addr);

    // 4. peek_agent + 5. answer_dialog
    if target_host == "herdr" {
        let sess = target_session.unwrap_or("alpha");
        sb.set_herdr_status(sess, &pane_id, "blocked");
        sb.set_herdr_screen(
            sess,
            &pane_id,
            &blocking_approval_screen(&format!("ac1-{tag}")),
        );
        sb.set_herdr_after_keys(sess, &pane_id, &clean_herdr_idle_screen(), "idle");
    } else {
        sb.set_hc_status(&pane_id, "blocked");
        sb.set_hc_screen(&pane_id, &blocking_approval_screen(&format!("ac1-{tag}")));
        sb.set_hc_after_keys(&pane_id, "› Ask anything...\n", "idle");
    }
    let peeked = mcp.call_ok(
        "peek_agent",
        json!({ "to": format!("instance:{inst_id}"), "lines": 25 }),
        meta.clone(),
    );
    let prompt_id = peeked["blocking"]["prompt_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{client_id} peek_agent missing prompt_id: {peeked}"))
        .to_string();
    let answered = mcp.call_ok(
        "answer_dialog",
        json!({ "to": format!("instance:{inst_id}"), "prompt_id": prompt_id, "choice": "1" }),
        meta.clone(),
    );
    assert_eq!(
        answered["status"], "unblocked",
        "{client_id} answer_dialog: {answered}"
    );

    // 6. send_message (queue + deliver)
    let send_res = mcp.call_ok(
        "send_message",
        json!({
            "to": format!("instance:{inst_id}"),
            "subject": format!("AC1 send {tag}"),
            "body": format!("perform send task for {tag}")
        }),
        meta.clone(),
    );
    let send_id = send_res["id"].as_str().unwrap().to_string();
    let send_op = send_res["operation_id"].as_str().unwrap().to_string();

    // 7. interrupt_agent (target is now working on the delivered send_message)
    let int_res = mcp.call_ok(
        "interrupt_agent",
        json!({ "to": format!("instance:{inst_id}"), "timeout_seconds": 3 }),
        meta.clone(),
    );
    assert_eq!(
        int_res["stop_status"], "interrupted",
        "{client_id} interrupt_agent must confirm interrupted: {int_res}"
    );
    assert_eq!(int_res["session_preserved"], true);

    // 8. ask_agent + explicit reply + 9. get_result
    let ask_res = mcp.call_ok(
        "ask_agent",
        json!({
            "to": format!("instance:{inst_id}"),
            "subject": format!("AC1 ask {tag}"),
            "body": format!("explicit ask body {tag}")
        }),
        meta.clone(),
    );
    let ask_id = ask_res["id"].as_str().unwrap().to_string();
    let reply_body = format!("AC1_REPLY_{tag}_OK");
    let rep_out = if target_host == "herdr" {
        let sess_sock = if target_session == Some("beta") {
            &sb.herdr_beta_sock
        } else {
            &sb.herdr_alpha_sock
        };
        sb.run_herdr_agent(
            sess_sock,
            &pane_id,
            &["reply", &ask_id, "--json"],
            Some(&reply_body),
        )
    } else {
        sb.run_hc_agent(&pane_id, &["reply", &ask_id, "--json"], Some(&reply_body))
    };
    assert!(
        rep_out.status.success(),
        "{client_id} target reply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_out.stdout),
        String::from_utf8_lossy(&rep_out.stderr)
    );
    let got_res = mcp.call_ok("get_result", json!({ "id": ask_id }), meta.clone());
    assert_eq!(got_res["answer"], "answered");
    assert_eq!(got_res["reply"]["body"], reply_body);
    assert_eq!(got_res["from"]["type"], "management");
    assert_eq!(got_res["from"]["id"], format!("mgr:{client_id}"));
    assert!(got_res["from"]["pane_id"].is_null());

    // Mark target idle after reply.
    if target_host == "herdr" {
        sb.set_herdr_status(target_session.unwrap_or("alpha"), &pane_id, "idle");
    } else {
        sb.set_hc_status(&pane_id, "idle");
    }

    // 10. list_tasks (summary listing includes both send_id and ask_id without leaking full body)
    let tasks = mcp.call_ok(
        "list_tasks",
        json!({ "agent": inst_id, "limit": 20 }),
        meta.clone(),
    );
    let rows = tasks["tasks"].as_array().unwrap();
    assert!(
        rows.iter().any(|r| r["id"] == ask_id) && rows.iter().any(|r| r["id"] == send_id),
        "{client_id} list_tasks must include ask_id & send_id: {tasks}"
    );
    assert!(
        !tasks.to_string().contains(&reply_body),
        "{client_id} list_tasks summary must not leak full reply body"
    );
    let _ = send_op;

    // 11. cancel_task (block target so queued task stays unstarted, then cancel)
    //     On herdr: unsent draft holds queue; on hc: native working/busy state holds queue.
    if target_host == "herdr" {
        sb.set_herdr_screen(
            target_session.unwrap_or("alpha"),
            &pane_id,
            &draft_screen_with_canary("ac1-draft-hold"),
        );
    } else {
        sb.set_hc_status(&pane_id, "working");
    }
    let queued_ask = mcp.call_ok(
        "send_message",
        json!({
            "to": format!("instance:{inst_id}"),
            "body": format!("queued task to cancel {tag}")
        }),
        meta.clone(),
    );
    let cancel_id = queued_ask["id"].as_str().unwrap().to_string();
    assert_eq!(queued_ask["delivery"], "queued");
    let cancelled = mcp.call_ok("cancel_task", json!({ "id": cancel_id }), meta.clone());
    assert_eq!(
        cancelled["queue_state"], "cancelled",
        "{client_id} cancel_task: {cancelled}"
    );

    // Clear hold back to clean idle.
    if target_host == "herdr" {
        sb.set_herdr_screen(
            target_session.unwrap_or("alpha"),
            &pane_id,
            &clean_herdr_idle_screen(),
        );
    } else {
        sb.set_hc_status(&pane_id, "idle");
        sb.set_hc_screen(&pane_id, "› Ask anything...\n");
    }

    // 12. resolve_delivery (arm lost-ack fault -> delivery_unknown -> abandon & unpause)
    if target_host == "herdr" {
        sb.arm_herdr_stalled_once(target_session.unwrap_or("alpha"), &pane_id);
    } else {
        sb.arm_hc_unknown_once(&pane_id);
    }
    let unk_resp = mcp.call_tool(
        "send_message",
        json!({
            "to": format!("instance:{inst_id}"),
            "body": format!("lost ack item {tag}")
        }),
        meta.clone(),
    );
    let unk_id = unk_resp["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .or_else(|| unk_resp["result"]["structuredContent"]["error"]["data"]["id"].as_str())
        .unwrap_or_else(|| {
            panic!("{client_id} lost-ack send_message missing durable id: {unk_resp}")
        })
        .to_string();
    let resolved = mcp.call_ok(
        "resolve_delivery",
        json!({
            "id": unk_id,
            "action": "abandon",
            "note": format!("ac1 verified abandon {tag}")
        }),
        meta.clone(),
    );
    assert_eq!(resolved["resolution"]["human_decision"], "abandon");
    assert_eq!(resolved["target_unpaused"], true);
    assert_eq!(resolved["host_receipt_recorded"], false);

    // Ensure idle & clean screen before direct close.
    if target_host == "herdr" {
        sb.set_herdr_status(target_session.unwrap_or("alpha"), &pane_id, "idle");
        sb.set_herdr_screen(
            target_session.unwrap_or("alpha"),
            &pane_id,
            &clean_herdr_idle_screen(),
        );
    } else {
        sb.set_hc_status(&pane_id, "idle");
        sb.set_hc_screen(&pane_id, "› Ask anything...\n");
    }

    // 13. close_agent (direct idle close)
    let closed = mcp.call_ok(
        "close_agent",
        json!({ "to": format!("instance:{inst_id}") }),
        meta,
    );
    assert_eq!(
        closed["status"], "closed",
        "{client_id} close_agent: {closed}"
    );
    assert_eq!(closed["all_succeeded"], true);

    mcp.close();
}

fn exercise_all_13_ops_via_cli(
    sb: &AcceptanceSandbox,
    tag: &str,
    herdr_caller: Option<(&str, &str)>,
) {
    let run = |args: &[&str], stdin_body: Option<&str>| -> Output {
        if let Some((sock, pane)) = herdr_caller {
            sb.run_manage_in_herdr_pane(sock, pane, args, stdin_body)
        } else {
            sb.run_manage(args, stdin_body)
        }
    };

    // 1. manage who
    let who = run(&["manage", "who", "--json"], None);
    assert!(
        who.status.success(),
        "CLI {tag} manage who failed: {}",
        String::from_utf8_lossy(&who.stderr)
    );
    let who_doc = parse_json_stdout(&who);
    assert!(who_doc["data"]["agents"].as_array().unwrap().len() >= 3);

    // 2. manage start
    let name = format!("cli-{tag}");
    let started_out = run(
        &[
            "manage",
            "start",
            "--host",
            "herdr",
            "--session",
            "alpha",
            "--cwd",
            &sb.proj_alpha.to_string_lossy(),
            "codex",
            "--full-name",
            &name,
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        started_out.status.success(),
        "CLI {tag} manage start failed: {}",
        String::from_utf8_lossy(&started_out.stderr)
    );
    let started = parse_json_stdout(&started_out)["data"].clone();
    let inst_id = started["instance_id"].as_str().unwrap().to_string();
    let pane_id = started["pane_id"].as_str().unwrap().to_string();

    // 3. manage rename
    let ren_out = run(
        &[
            "manage",
            "rename",
            &format!("instance:{inst_id}"),
            &format!("{name}-ren"),
            "--json",
        ],
        None,
    );
    assert!(
        ren_out.status.success(),
        "CLI {tag} manage rename failed: {}",
        String::from_utf8_lossy(&ren_out.stderr)
    );
    assert_eq!(parse_json_stdout(&ren_out)["data"]["instance_id"], inst_id);

    // 4. manage peek + 5. manage answer
    sb.set_herdr_status("alpha", &pane_id, "blocked");
    sb.set_herdr_screen(
        "alpha",
        &pane_id,
        &blocking_approval_screen(&format!("cli-{tag}")),
    );
    sb.set_herdr_after_keys("alpha", &pane_id, &clean_herdr_idle_screen(), "idle");
    let pk_out = run(
        &[
            "manage",
            "peek",
            &format!("instance:{inst_id}"),
            "--lines",
            "25",
            "--json",
        ],
        None,
    );
    assert!(
        pk_out.status.success(),
        "CLI {tag} manage peek failed: {}",
        String::from_utf8_lossy(&pk_out.stderr)
    );
    let prompt_id = parse_json_stdout(&pk_out)["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ans_out = run(
        &[
            "manage",
            "answer",
            &format!("instance:{inst_id}"),
            "--prompt-id",
            &prompt_id,
            "--choice",
            "1",
            "--json",
        ],
        None,
    );
    assert!(
        ans_out.status.success(),
        "CLI {tag} manage answer failed: {}",
        String::from_utf8_lossy(&ans_out.stderr)
    );
    assert_eq!(parse_json_stdout(&ans_out)["data"]["status"], "unblocked");

    // 6. manage send + 7. manage interrupt
    let send_out = run(
        &["manage", "send", &format!("instance:{inst_id}"), "--json"],
        Some(&format!("cli send work {tag}")),
    );
    assert!(
        send_out.status.success(),
        "CLI {tag} manage send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let send_id = parse_json_stdout(&send_out)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let int_out = run(
        &[
            "manage",
            "interrupt",
            &format!("instance:{inst_id}"),
            "--timeout",
            "3",
            "--json",
        ],
        None,
    );
    assert!(
        int_out.status.success(),
        "CLI {tag} manage interrupt failed: {}",
        String::from_utf8_lossy(&int_out.stderr)
    );
    assert_eq!(
        parse_json_stdout(&int_out)["data"]["stop_status"],
        "interrupted"
    );

    // 8. manage ask + reply + 9. manage result (verifying management identity NEVER borrows Herdr pane!)
    let ask_out = run(
        &[
            "manage",
            "ask",
            &format!("instance:{inst_id}"),
            "-s",
            &format!("CLI ask {tag}"),
            "--json",
        ],
        Some(&format!("cli ask body {tag}")),
    );
    assert!(
        ask_out.status.success(),
        "CLI {tag} manage ask failed: {}",
        String::from_utf8_lossy(&ask_out.stderr)
    );
    let ask_id = parse_json_stdout(&ask_out)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let reply_body = format!("CLI_REPLY_{tag}_OK");
    let rep = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        &pane_id,
        &["reply", &ask_id, "--json"],
        Some(&reply_body),
    );
    assert!(rep.status.success());

    let res_out = run(&["manage", "result", &ask_id, "--json"], None);
    assert!(res_out.status.success());
    let res_doc = parse_json_stdout(&res_out)["data"].clone();
    assert_eq!(res_doc["answer"], "answered");
    assert_eq!(res_doc["reply"]["body"], reply_body);
    assert_eq!(res_doc["from"]["type"], "management");
    assert!(
        res_doc["from"]["pane_id"].is_null(),
        "explicit manage CLI inside Herdr MUST NOT borrow pane identity: {res_doc}"
    );
    assert!(res_doc["from"]["session_id"].is_null());
    sb.set_herdr_status("alpha", &pane_id, "idle");

    // 10. manage tasks
    let tasks_out = run(&["manage", "tasks", "--agent", &inst_id, "--json"], None);
    assert!(tasks_out.status.success());
    let tasks_doc = parse_json_stdout(&tasks_out)["data"].clone();
    let rows = tasks_doc["tasks"].as_array().unwrap();
    assert!(rows.iter().any(|r| r["id"] == ask_id));
    assert!(rows.iter().any(|r| r["id"] == send_id));

    // 11. manage cancel
    sb.set_herdr_screen("alpha", &pane_id, &draft_screen_with_canary("cli-draft"));
    let q_out = run(
        &["manage", "send", &format!("instance:{inst_id}"), "--json"],
        Some(&format!("cli queued cancel {tag}")),
    );
    assert!(q_out.status.success());
    let q_id = parse_json_stdout(&q_out)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let c_out = run(&["manage", "cancel", &q_id, "--json"], None);
    assert!(
        c_out.status.success(),
        "CLI {tag} manage cancel failed: {}",
        String::from_utf8_lossy(&c_out.stderr)
    );
    assert_eq!(
        parse_json_stdout(&c_out)["data"]["queue_state"],
        "cancelled"
    );
    sb.set_herdr_screen("alpha", &pane_id, &clean_herdr_idle_screen());

    // 12. manage resolve-delivery
    sb.arm_herdr_stalled_once("alpha", &pane_id);
    let unk_out = run(
        &["manage", "send", &format!("instance:{inst_id}"), "--json"],
        Some(&format!("cli lost ack {tag}")),
    );
    let unk_doc = parse_json_stdout(&unk_out);
    let unk_id = unk_doc["data"]["id"]
        .as_str()
        .or_else(|| unk_doc["error"]["data"]["id"].as_str())
        .unwrap_or_else(|| panic!("CLI {tag} lost-ack missing durable id: {unk_doc}"))
        .to_string();
    let rd_out = run(
        &[
            "manage",
            "resolve-delivery",
            &unk_id,
            "--action",
            "abandon",
            "--note",
            "cli verified",
            "--json",
        ],
        None,
    );
    assert!(
        rd_out.status.success(),
        "CLI {tag} resolve-delivery failed: {}",
        String::from_utf8_lossy(&rd_out.stderr)
    );
    assert_eq!(parse_json_stdout(&rd_out)["data"]["target_unpaused"], true);

    // 13. manage close
    sb.set_herdr_status("alpha", &pane_id, "idle");
    sb.set_herdr_screen("alpha", &pane_id, &clean_herdr_idle_screen());
    let cl_out = run(
        &["manage", "close", &format!("instance:{inst_id}"), "--json"],
        None,
    );
    assert!(
        cl_out.status.success(),
        "CLI {tag} manage close failed: {}",
        String::from_utf8_lossy(&cl_out.stderr)
    );
    assert_eq!(parse_json_stdout(&cl_out)["data"]["status"], "closed");
}

#[test]
fn ac1_six_entry_surfaces_x_13_management_ops() {
    let sb = AcceptanceSandbox::new("pm52ac1-");
    let _apps = sb.setup_all_four_desktop_clients("full");

    // Surfaces 1–4: All 4 Desktop MCP management clients (each independently runs all 13 ops).
    exercise_all_13_ops_via_desktop_mcp(
        &sb,
        antigravity::CLIENT_ID,
        "agy-desk",
        "herdr",
        Some("alpha"),
        None,
    );
    exercise_all_13_ops_via_desktop_mcp(
        &sb,
        codex::CODEX_CLIENT_ID,
        "cdx-desk",
        "herdr",
        Some("beta"),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": "codex-view-thread-ac1" } })),
    );
    exercise_all_13_ops_via_desktop_mcp(&sb, deepseek::CLIENT_ID, "dsh-desk", "hc", None, None);
    exercise_all_13_ops_via_desktop_mcp(
        &sb,
        claude::CLIENT_ID,
        "cld-desk",
        "herdr",
        Some("alpha"),
        None,
    );

    // Surface 5: Explicit management CLI in ordinary terminal (outside Herdr; `agy` scenario).
    exercise_all_13_ops_via_cli(&sb, "term-agy", None);

    // Surface 6: Explicit management CLI inside Herdr (`agy-console@w1:p9` in `herdr/alpha`).
    // Verifies all 13 ops work from inside Herdr WITHOUT borrowing pane `w1:p9` identity!
    exercise_all_13_ops_via_cli(&sb, "herdr-agy", Some((&sb.herdr_alpha_sock, "w1:p9")));
}

// ===========================================================================
// AC2: Dual herdr + hc Same-Name Targets, Multi-Entry Concurrency & Isolation
// ===========================================================================

#[test]
fn ac2_dual_herdr_hc_same_name_multi_entry_concurrency_and_isolation() {
    let sb = AcceptanceSandbox::new("pm52ac2-");
    let _apps = sb.setup_all_four_desktop_clients("full");

    let mut claude_mcp = sb.spawn_manage_mcp(claude::CLIENT_ID);
    let mut agy_mcp = sb.spawn_manage_mcp(antigravity::CLIENT_ID);

    // 1. Same-name `worker` exists in ALL 3 workspace sessions (`herdr/alpha`, `herdr/beta`, `hc/app`).
    //    Unqualified `worker` MUST fail closed with `ambiguous_target`!
    let ambig = claude_mcp.call_tool(
        "ask_agent",
        json!({ "to": "worker", "body": "ambiguous check" }),
        None,
    );
    assert_eq!(ambig["result"]["isError"], true);
    assert_eq!(
        ambig["result"]["structuredContent"]["error"]["code"], "ambiguous_target",
        "same-name target across 2 herdr sessions + hc must require unique address: {ambig}"
    );
    // Qualified addresses disambiguate cleanly across all 3 workspace sessions.
    for qual in [
        "herdr/alpha/worker@w1:p2",
        "herdr/beta/worker@w1:p2",
        "hc/app/worker@t2",
    ] {
        let pk = claude_mcp.call_ok("peek_agent", json!({ "to": qual, "lines": 10 }), None);
        assert_eq!(pk["address"], qual);
    }

    // 2. Ordinary peer direct-chat inside same session (`alpha-lead` -> `worker@w1:p2`) succeeds!
    let peer_ask_out = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &["ask", "worker", "-s", "Peer direct chat", "--json"],
        Some("peer direct question"),
    );
    assert!(peer_ask_out.status.success());
    let peer_ask_id = parse_json_stdout(&peer_ask_out)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let peer_rep = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p2",
        &["reply", &peer_ask_id, "--json"],
        Some("PEER_DIRECT_CHAT_OK"),
    );
    assert!(peer_rep.status.success());
    sb.set_herdr_status("alpha", "w1:p2", "idle");

    // 3. Parent (`alpha-lead@w1:p1`) spawns a sub-agent `sub-shared`.
    let sp_out = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--name",
            "sub-shared",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        sp_out.status.success(),
        "spawn failed: {}",
        String::from_utf8_lossy(&sp_out.stderr)
    );
    let sp_doc = parse_json_stdout(&sp_out)["data"].clone();
    let sub_inst = sp_doc["child_instance_id"].as_str().unwrap().to_string();
    let sub_pane = sp_doc["pane_id"].as_str().unwrap().to_string();

    // Single-level isolation negatives:
    // - Ordinary peer (`worker@w1:p2`) CANNOT ask/peek/steer/stop/dismiss another parent's sub-agent.
    for cmd_args in [
        vec!["ask", "sub-shared", "--json"],
        vec!["peek", "sub-shared", "--json"],
        vec!["stop", "sub-shared", "--json"],
        vec!["dismiss", "sub-shared", "--json"],
    ] {
        let stdin_opt = if cmd_args[0] == "ask" {
            Some("unauthorized")
        } else {
            None
        };
        let out = sb.run_herdr_agent(&sb.herdr_alpha_sock, "w1:p2", &cmd_args, stdin_opt);
        assert_eq!(
            out.status.code(),
            Some(9),
            "ordinary peer must be rejected with exit 9 for {:?}: stdout={}",
            cmd_args,
            String::from_utf8_lossy(&out.stdout)
        );
    }
    // - Sub-agent CANNOT spawn a nested sub-agent or ask another peer!
    let nested_spawn = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        &sub_pane,
        &["spawn", "codex", "--no-prompt", "--json"],
        None,
    );
    assert_eq!(nested_spawn.status.code(), Some(9));
    let sub_peer_ask = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        &sub_pane,
        &["ask", "worker", "--json"],
        Some("sub-agent attempting peer contact"),
    );
    assert_eq!(sub_peer_ask.status.code(), Some(9));

    // 4. Multi-entry concurrent management of the SAME sub-agent (Barrier across 2 full entries):
    //    One task starts Turn 1; the second queues behind Turn 1 without overlap!
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);
    let sub_target_1 = format!("instance:{sub_inst}");
    let sub_target_2 = format!("instance:{sub_inst}");

    let t1 = thread::spawn(move || {
        b1.wait();
        let r = claude_mcp.call_ok(
            "send_message",
            json!({ "to": sub_target_1, "body": "MGMT_BODY_SECRET_FROM_CLAUDE_1" }),
            None,
        );
        (claude_mcp, r)
    });
    let t2 = thread::spawn(move || {
        b2.wait();
        let r = agy_mcp.call_ok(
            "send_message",
            json!({ "to": sub_target_2, "body": "MGMT_BODY_FROM_AGY_2" }),
            None,
        );
        (agy_mcp, r)
    });
    let (mut claude_mcp, res1) = t1.join().unwrap();
    let (mut agy_mcp, res2) = t2.join().unwrap();
    let deliv_states = [
        res1["delivery"].as_str().unwrap(),
        res2["delivery"].as_str().unwrap(),
    ];
    assert!(
        deliv_states.contains(&"delivered") && deliv_states.contains(&"queued"),
        "concurrent multi-entry send to same sub-agent must deliver 1 & queue 1: {res1} / {res2}"
    );
    let first_task_id = if res1["delivery"] == "delivered" {
        res1["id"].as_str().unwrap().to_string()
    } else {
        res2["id"].as_str().unwrap().to_string()
    };
    let queued_task_id = if res1["delivery"] == "queued" {
        res1["id"].as_str().unwrap().to_string()
    } else {
        res2["id"].as_str().unwrap().to_string()
    };

    // 5. Parent observation & non-interference during management turn + busy non-preemption!
    let parent_mine = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &["who", "--mine", "--json"],
        None,
    );
    assert!(parent_mine.status.success());
    let parent_peek = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &["peek", "sub-shared", "--json"],
        None,
    );
    assert!(parent_peek.status.success());
    assert!(
        !String::from_utf8_lossy(&parent_peek.stdout).contains("MGMT_BODY_SECRET_FROM_CLAUDE_1"),
        "parent peek must not auto-receive management task body"
    );

    // Parent busy non-preemption: asking busy sub-agent MUST fail with busy / not preempt queued mgmt task!
    let parent_busy_ask = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &["ask", "sub-shared", "--json"],
        Some("parent trying to preempt"),
    );
    assert!(
        !parent_busy_ask.status.success(),
        "parent ask on busy sub-agent must not preempt"
    );
    // Parent steer, stop, dismiss --force MUST ALL be forbidden during management turn!
    let parent_steer = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &["steer", "sub-shared", "--json"],
        Some("parent interfering"),
    );
    assert_eq!(
        parent_steer.status.code(),
        Some(9),
        "parent steer must be rejected during management turn"
    );
    let parent_stop = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &["stop", "sub-shared", "--json"],
        None,
    );
    assert_eq!(
        parent_stop.status.code(),
        Some(9),
        "parent stop must be rejected during management turn"
    );
    let parent_dismiss = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &["dismiss", "sub-shared", "--force", "--json"],
        None,
    );
    assert_eq!(
        parent_dismiss.status.code(),
        Some(9),
        "parent dismiss --force must be rejected during management turn"
    );

    // 6. Popup generation change on sub-agent: identical text prompt gen-1 -> gen-2 rejects stale prompt_id!
    sb.set_herdr_status("alpha", &sub_pane, "blocked");
    sb.set_herdr_screen(
        "alpha",
        &sub_pane,
        &blocking_approval_screen("identical-popup"),
    );
    let pk1 = claude_mcp.call_ok(
        "peek_agent",
        json!({ "to": format!("instance:{sub_inst}") }),
        None,
    );
    let pid_gen1 = pk1["blocking"]["prompt_id"].as_str().unwrap().to_string();
    // Simulate popup disappearing & reappearing with IDENTICAL text (generation advances!).
    sb.set_herdr_status("alpha", &sub_pane, "working");
    sb.set_herdr_screen("alpha", &sub_pane, &clean_herdr_idle_screen());
    let _ = claude_mcp.call_ok(
        "peek_agent",
        json!({ "to": format!("instance:{sub_inst}") }),
        None,
    );
    sb.set_herdr_status("alpha", &sub_pane, "blocked");
    sb.set_herdr_screen(
        "alpha",
        &sub_pane,
        &blocking_approval_screen("identical-popup"),
    );
    sb.set_herdr_after_keys("alpha", &sub_pane, &clean_herdr_idle_screen(), "working");
    let pk2 = claude_mcp.call_ok(
        "peek_agent",
        json!({ "to": format!("instance:{sub_inst}") }),
        None,
    );
    let pid_gen2 = pk2["blocking"]["prompt_id"].as_str().unwrap().to_string();
    assert_ne!(
        pid_gen1, pid_gen2,
        "reappearing identical popup must mint a fresh generation prompt_id"
    );

    // Parent cannot answer management-turn popup!
    let parent_ans = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &[
            "answer",
            "sub-shared",
            "--prompt-id",
            &pid_gen2,
            "--choice",
            "1",
            "--json",
        ],
        None,
    );
    assert_eq!(parent_ans.status.code(), Some(9));
    // Replaying gen-1 prompt_id from management MUST fail closed (`operation_conflict`)!
    let stale_ans = claude_mcp.call_tool(
        "answer_dialog",
        json!({ "to": format!("instance:{sub_inst}"), "prompt_id": pid_gen1, "choice": "1" }),
        None,
    );
    assert_eq!(stale_ans["result"]["isError"], true);
    assert_eq!(
        stale_ans["result"]["structuredContent"]["error"]["code"],
        "operation_conflict"
    );
    // Gen-2 prompt_id succeeds cleanly!
    let ok_ans = claude_mcp.call_ok(
        "answer_dialog",
        json!({ "to": format!("instance:{sub_inst}"), "prompt_id": pid_gen2, "choice": "1" }),
        None,
    );
    assert_eq!(ok_ans["status"], "unblocked");

    // Complete Turn 1 via explicit reply so queued Turn 2 starts automatically!
    let rep1 = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        &sub_pane,
        &["reply", &first_task_id, "--json"],
        Some("TURN_1_COMPLETE"),
    );
    assert!(rep1.status.success());
    sb.set_herdr_status("alpha", &sub_pane, "idle");

    // Wait for Turn 2 (`queued_task_id`) to be auto-dispatched from the queue!
    wait_until(
        Duration::from_secs(6),
        "Turn 2 delivered from queue",
        || {
            let r = agy_mcp.call_ok("get_result", json!({ "id": queued_task_id }), None);
            r["delivery"] == "delivered"
        },
    );

    // 7. Stale interrupt targeting closed Turn 1 MUST fail closed and NEVER harm active Turn 2!
    let stale_int = claude_mcp.call_tool(
        "interrupt_agent",
        json!({ "to": format!("instance:{sub_inst}"), "turn": 1 }),
        None,
    );
    assert_eq!(stale_int["result"]["isError"], true);
    assert_eq!(
        stale_int["result"]["structuredContent"]["error"]["code"], "operation_conflict",
        "stale turn-1 interrupt must not harm Turn 2: {stale_int}"
    );
    // Verify Turn 2 is STILL open (`pending`).
    let t2_status = agy_mcp.call_ok("get_result", json!({ "id": queued_task_id }), None);
    assert_eq!(t2_status["answer"], "pending");

    // 8. Force-close impact scope re-verification on `herdr/beta/worker@w1:p2`:
    //    Draft causes `confirmation_required`; adding a queued task changes impact -> `impact_changed`
    //    with ZERO host close; confirming fresh snapshot closes cleanly!
    sb.set_herdr_screen("beta", "w1:p2", &draft_screen_with_canary("ac2-beta-draft"));
    let pre_close = claude_mcp.call_tool(
        "close_agent",
        json!({ "to": "herdr/beta/worker@w1:p2" }),
        None,
    );
    assert_eq!(
        pre_close["result"]["structuredContent"]["data"]["status"], "confirmation_required",
        "unsent draft must require confirmation: {pre_close}"
    );
    let snap1 = pre_close["result"]["structuredContent"]["data"]["confirm_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Mutate impact scope by enqueuing a new task on `herdr/beta/worker@w1:p2`.
    let _ = agy_mcp.call_ok(
        "send_message",
        json!({ "to": "herdr/beta/worker@w1:p2", "body": "impact changed task" }),
        None,
    );
    let drifted = claude_mcp.call_tool(
        "close_agent",
        json!({ "to": "herdr/beta/worker@w1:p2", "force": true, "confirm_snapshot_id": snap1 }),
        None,
    );
    assert_eq!(
        drifted["result"]["structuredContent"]["data"]["status"], "impact_changed",
        "changed impact scope must refuse force close and issue fresh snapshot: {drifted}"
    );
    let snap2 = drifted["result"]["structuredContent"]["data"]["confirm_snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(snap1, snap2);
    // Re-confirmed with fresh snapshot -> closes cleanly!
    let forced_ok = claude_mcp.call_ok(
        "close_agent",
        json!({ "to": "herdr/beta/worker@w1:p2", "force": true, "confirm_snapshot_id": snap2 }),
        None,
    );
    assert_eq!(forced_ok["status"], "closed");

    // 9. Transient host unreachable NEVER triggers parent-exit cleanup; confirmed parent exit
    //    cascades ONLY to owned `sub-shared` and leaves colleague `herdr/alpha/worker@w1:p2` alive!
    fs::write(sb.mock_state.join("session_unreachable_alpha"), "1").unwrap();
    let _ = claude_mcp.call_ok("list_agents", json!({}), None);
    thread::sleep(Duration::from_millis(350));
    fs::remove_file(sb.mock_state.join("session_unreachable_alpha")).unwrap();
    // Sub-agent must STILL be live after transient outage!
    let after_outage = claude_mcp.call_ok("list_agents", json!({}), None);
    assert!(
        after_outage["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["instance_id"] == sub_inst),
        "transient outage must NEVER trigger parent-exit cascade"
    );

    // Now simulate CONFIRMED true exit of parent `alpha-lead@w1:p1`!
    sb.remove_herdr_agent("alpha", "w1:p1");
    wait_until(
        Duration::from_secs(6),
        "confirmed true parent exit cascades cleanup to owned sub-agent",
        || {
            let listed = claude_mcp.call_ok("list_agents", json!({}), None);
            let agents = listed["agents"].as_array().unwrap();
            let sub_gone = !agents.iter().any(|a| a["instance_id"] == sub_inst);
            let peer_alive = agents
                .iter()
                .any(|a| a["address"] == "herdr/alpha/worker@w1:p2");
            sub_gone && peer_alive
        },
    );
    // In-flight management Turn 2 on `sub-shared` now shows `exited` outcome (`no_reply` + `terminal_outcome: exited`)!
    let t2_after_exit = agy_mcp.call_tool("get_result", json!({ "id": queued_task_id }), None);
    let t2_data = &t2_after_exit["result"]["structuredContent"]["data"];
    assert_eq!(
        t2_data["turn_state"], "closed",
        "t2 after parent exit: {t2_after_exit}"
    );
    assert_eq!(
        t2_data["terminal_outcome"], "exited",
        "t2 after parent exit: {t2_after_exit}"
    );
    assert_eq!(
        t2_data["result_availability"], "exited",
        "t2 after parent exit: {t2_after_exit}"
    );

    claude_mcp.close();
    agy_mcp.close();
}

// ===========================================================================
// AC3: Auth & Security Matrix (Legacy Upgrade, Ambiguity, Revoke vs Disconnect,
//      15m CLI Session & --poll Non-Renewal, Unbindable Fallback, Relay Isolation)
// ===========================================================================

#[test]
fn ac3_auth_security_matrix_upgrade_ambiguity_revoke_session_and_relay() {
    let sb = AcceptanceSandbox::new("pm52ac3-");
    // Enable private file relay in config so we can prove relay non-escalation on the same daemon!
    fs::write(
        sb.config_dir.join("config.toml"),
        "[relay]\nenabled = true\nallowed_hosts = [\"herdr\"]\n",
    )
    .unwrap();

    // 1. Pair all 4 desktop clients at default `legacy_basic` scope.
    let apps = sb.setup_all_four_desktop_clients("legacy_basic");

    // Spawn a sub-agent so we can prove `legacy_basic` cannot message sub-agents.
    let sp = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--name",
            "sub-auth",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "spawn sub-auth failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp.stdout),
        String::from_utf8_lossy(&sp.stderr)
    );
    let sub_inst = parse_json_stdout(&sp)["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Every `legacy_basic` client sees strictly 3 tools and rejects Phase 3 ops + sub-agent ask.
    for cid in [
        antigravity::CLIENT_ID,
        codex::CODEX_CLIENT_ID,
        deepseek::CLIENT_ID,
        claude::CLIENT_ID,
    ] {
        let mut m = sb.spawn_manage_mcp(cid);
        assert_eq!(
            m.tools_list(),
            vec!["list_agents", "ask_agent", "get_result"]
        );
        let sub_ask = m.call_tool(
            "ask_agent",
            json!({ "to": format!("instance:{sub_inst}"), "body": "legacy sub deny" }),
            None,
        );
        assert_eq!(sub_ask["result"]["isError"], true);
        assert_eq!(
            sub_ask["result"]["structuredContent"]["error"]["code"],
            "not_authorized"
        );
        let p3_reject = m.call_tool(
            "send_message",
            json!({ "to": "herdr/alpha/worker@w1:p2", "body": "legacy p3 deny" }),
            None,
        );
        assert_eq!(p3_reject["error"]["code"], -32602);
        m.close();
    }
    assert_eq!(
        sb.herdr_deliveries().len(),
        0,
        "legacy denials must produce ZERO deliveries"
    );

    // 2. Per-client upgrade: upgrade ONLY `claude-desktop`; verify other 3 remain `legacy_basic`!
    let mut claude_pre = sb.spawn_manage_mcp(claude::CLIENT_ID);
    assert_eq!(claude_pre.tools_list().len(), 3);
    let upg_claude = sb.run_manage(&["manage", "upgrade", claude::CLIENT_ID, "--json"], None);
    assert!(upg_claude.status.success());
    assert_eq!(
        parse_json_stdout(&upg_claude)["data"]["management_scope"],
        "full"
    );
    // Pre-upgrade connection fails closed immediately (`[]` + `credential_revoked`).
    assert!(claude_pre.tools_list().is_empty());
    let stale_list = claude_pre.call_tool("list_agents", json!({}), None);
    assert_eq!(
        stale_list["result"]["structuredContent"]["error"]["code"],
        "credential_revoked"
    );
    claude_pre.close();

    // Reconnect `claude-desktop` -> 13 tools; `deepseek-desktop` still 3 tools!
    let mut claude_full = sb.spawn_manage_mcp(claude::CLIENT_ID);
    assert_eq!(claude_full.tools_list().len(), 13);
    let mut ds_still_legacy = sb.spawn_manage_mcp(deepseek::CLIENT_ID);
    assert_eq!(ds_still_legacy.tools_list().len(), 3);
    ds_still_legacy.close();

    // 3. Ambiguous-origin independent human confirmation & cancel (zero side effects!):
    //    Upgrade `deepseek-desktop` (which sets `provenance_ambiguity == Some(...)`).
    let upg_ds = sb.run_manage(&["manage", "upgrade", deepseek::CLIENT_ID, "--json"], None);
    assert!(upg_ds.status.success());
    let mut ds_full = sb.spawn_manage_mcp(deepseek::CLIENT_ID);
    assert_eq!(ds_full.tools_list().len(), 13);

    // Deny sensitive local user confirmation -> sensitive ops fail with `auth_denied` & ZERO side effects!
    sb.set_sensitive_auth_policy("deny");
    let deliv_before = sb.herdr_deliveries().len();
    // Baseline read (`list_agents`) still succeeds without extra confirmation.
    let _ = ds_full.call_ok("list_agents", json!({}), None);
    for (op, args) in [
        (
            "send_message",
            json!({ "to": "herdr/alpha/worker@w1:p2", "body": "must not deliver" }),
        ),
        (
            "start_agent",
            json!({ "host": "herdr", "session": "alpha", "kind": "codex", "cwd": sb.proj_alpha.display().to_string(), "no_prompt": true }),
        ),
        (
            "rename_agent",
            json!({ "to": "herdr/alpha/worker@w1:p2", "full_name": "should-not-rename" }),
        ),
        ("close_agent", json!({ "to": "herdr/alpha/worker@w1:p2" })),
    ] {
        let r = ds_full.call_tool(op, args, None);
        assert_eq!(
            r["result"]["isError"], true,
            "ambiguous cancel must reject {op}: {r}"
        );
        assert_eq!(
            r["result"]["structuredContent"]["error"]["code"], "auth_denied",
            "ambiguous cancel must return auth_denied for {op}: {r}"
        );
    }
    assert_eq!(
        sb.herdr_deliveries().len(),
        deliv_before,
        "cancelled ambiguous-origin ops must cause ZERO deliveries"
    );
    // Approve sensitive confirmation -> succeeds!
    sb.set_sensitive_auth_policy("approve");
    let ds_send_ok = ds_full.call_ok(
        "send_message",
        json!({ "to": "herdr/alpha/worker@w1:p2", "body": "approved ambiguous send" }),
        None,
    );
    assert_eq!(ds_send_ok["delivery"], "delivered");
    ds_full.close();
    sb.set_herdr_status("alpha", "w1:p2", "idle");

    // 4. Revoke vs disconnect difference:
    //    (a) Disconnect `claude-desktop` -> both in-flight AND queued tasks survive!
    let upg_agy = sb.run_manage(
        &["manage", "upgrade", antigravity::CLIENT_ID, "--json"],
        None,
    );
    assert!(upg_agy.status.success());

    let claude_inflight = claude_full.call_ok(
        "ask_agent",
        json!({ "to": "herdr/alpha/worker@w1:p2", "body": "claude inflight before disconnect" }),
        None,
    );
    let claude_inflight_id = claude_inflight["id"].as_str().unwrap().to_string();
    // Put draft on target so next task queues unstarted.
    sb.set_herdr_screen(
        "alpha",
        "w1:p2",
        &draft_screen_with_canary("hold-for-disconnect"),
    );
    let claude_queued = claude_full.call_ok(
        "send_message",
        json!({ "to": "herdr/alpha/worker@w1:p2", "body": "claude queued before disconnect" }),
        None,
    );
    let claude_queued_id = claude_queued["id"].as_str().unwrap().to_string();
    assert_eq!(claude_queued["delivery"], "queued");
    // Disconnect `claude_full`!
    claude_full.close();
    // Clear draft -> disconnected client's queued task MUST still deliver & run!
    sb.set_herdr_status("alpha", "w1:p2", "idle");
    sb.set_herdr_screen("alpha", "w1:p2", &clean_herdr_idle_screen());
    wait_until(
        Duration::from_secs(6),
        "disconnected client queued task delivers",
        || {
            let out = sb.run_manage(&["manage", "result", &claude_queued_id, "--json"], None);
            parse_json_stdout(&out)["data"]["delivery"] == "delivered"
        },
    );
    // Reply to in-flight ask and verify reconnect reads it!
    assert!(
        sb.run_herdr_agent(
            &sb.herdr_alpha_sock,
            "w1:p2",
            &["reply", &claude_inflight_id, "--json"],
            Some("DISCONNECT_SURVIVED_OK")
        )
        .status
        .success()
    );
    let mut claude_reconnected = sb.spawn_manage_mcp(claude::CLIENT_ID);
    assert_eq!(
        claude_reconnected.call_ok("get_result", json!({ "id": claude_inflight_id }), None)["reply"]
            ["body"],
        "DISCONNECT_SURVIVED_OK"
    );

    //    (b) Revoke `antigravity-desktop` -> unstarted queued task under that grant is CANCELLED,
    //        already-delivered in-flight task CONTINUES & stays readable from `claude-desktop`,
    //        and re-pairing NEVER resurrects the revoked queued task!
    sb.set_herdr_status("beta", "w1:p2", "idle");
    let mut agy_full = sb.spawn_manage_mcp(antigravity::CLIENT_ID);
    let agy_inflight = agy_full.call_ok(
        "ask_agent",
        json!({ "to": "herdr/beta/worker@w1:p2", "body": "agy inflight before revoke" }),
        None,
    );
    let agy_inflight_id = agy_inflight["id"].as_str().unwrap().to_string();
    sb.set_herdr_screen(
        "beta",
        "w1:p2",
        &draft_screen_with_canary("hold-for-revoke"),
    );
    let agy_queued = agy_full.call_ok(
        "send_message",
        json!({ "to": "herdr/beta/worker@w1:p2", "body": "agy queued before revoke" }),
        None,
    );
    let agy_queued_id = agy_queued["id"].as_str().unwrap().to_string();
    assert_eq!(agy_queued["delivery"], "queued");

    let rev_out = sb.run_manage(
        &["manage", "revoke", antigravity::CLIENT_ID, "--json"],
        None,
    );
    assert!(rev_out.status.success());
    let rev_doc = parse_json_stdout(&rev_out)["data"].clone();
    assert!(
        rev_doc["cancelled_tasks"].as_u64().unwrap_or(0) >= 1
            || rev_doc["cancelled_task_ids"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
        "revoke must cancel unstarted queued task(s): {rev_doc}"
    );
    // Old `agy_full` connection immediately rejected!
    let agy_after_rev = agy_full.call_tool("list_agents", json!({}), None);
    assert_eq!(
        agy_after_rev["result"]["structuredContent"]["error"]["code"],
        "credential_revoked"
    );
    agy_full.close();

    // Unstarted queued task is terminal (`cancelled` / `credential_revoked`), NEVER delivered even after draft clears!
    sb.set_herdr_status("beta", "w1:p2", "idle");
    sb.set_herdr_screen("beta", "w1:p2", &clean_herdr_idle_screen());
    thread::sleep(Duration::from_millis(250));
    let q_after_rev =
        claude_reconnected.call_tool("get_result", json!({ "id": agy_queued_id }), None);
    assert_eq!(
        q_after_rev["result"]["structuredContent"]["error"]["code"], "cancelled",
        "revoked queued task must report cancelled error: {q_after_rev}"
    );
    assert_eq!(
        q_after_rev["result"]["structuredContent"]["data"]["queue_state"],
        "cancelled"
    );
    assert_eq!(
        q_after_rev["result"]["structuredContent"]["data"]["cancel_reason"],
        "credential_revoked"
    );
    // In-flight task continues & can be replied to and read from another trusted entry (`claude-desktop`)!
    assert!(
        sb.run_herdr_agent(
            &sb.herdr_beta_sock,
            "w1:p2",
            &["reply", &agy_inflight_id, "--json"],
            Some("INFLIGHT_SURVIVED_REVOKE_OK")
        )
        .status
        .success()
    );
    let inf_read = claude_reconnected.call_ok("get_result", json!({ "id": agy_inflight_id }), None);
    assert_eq!(inf_read["reply"]["body"], "INFLIGHT_SURVIVED_REVOKE_OK");
    // Re-pair `antigravity-desktop` -> cancelled queued task MUST NOT resurrect!
    let repair = sb.run_manage(
        &[
            "manage",
            "pair",
            antigravity::CLIENT_ID,
            "--app",
            apps.antigravity_app.to_str().unwrap(),
            "--scope",
            "full",
            "--json",
        ],
        None,
    );
    assert!(repair.status.success());
    thread::sleep(Duration::from_millis(200));
    assert!(
        !sb.herdr_deliveries().iter().any(|d| d["text"]
            .as_str()
            .is_some_and(|t| t.contains("agy queued before revoke"))),
        "re-pairing must NEVER resurrect revoked queued task"
    );
    claude_reconnected.close();

    // 5. Continuous CLI 15-minute idle expiry, `--poll` non-renewal, non-inheritance & unbindable fallback!
    sb.set_test_clock(2_000_000);
    // Detached non-TTY -> cannot bind continuous session, transparently falls back to per-op auth!
    let run_detached = |args: &[&str]| -> Output {
        let mut c = sb.cmd(args);
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            c.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        c.output().unwrap()
    };
    let det_start = run_detached(&["manage", "session", "start", "--json"]);
    assert!(!det_start.status.success());
    assert_eq!(
        parse_json_stdout(&det_start)["error"]["code"],
        "auth_denied"
    );
    let det_who = run_detached(&["manage", "who", "--json"]);
    assert!(
        det_who.status.success(),
        "unbindable CLI must fall back to per-op auth"
    );

    // `--yes` bypass rejected with exit 2!
    let yes_rej = sb.run_manage(&["manage", "who", "--yes"], None);
    assert_eq!(yes_rej.status.code(), Some(2));

    let pty_a = PtyPair::open();
    let mut shell_a = pty_a.spawn_shell(&sb, &[]);
    let (rc, out, err) = shell_a.run_sh("\"$PATMAT_BIN\" manage session start --json");
    assert_eq!(rc, 0, "session start failed: out={out} err={err}");
    let sess_id = serde_json::from_str::<Value>(&out).unwrap()["data"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Flip per-op auth to `deny` so ONLY the bound session can succeed!
    sb.set_auth_policy("deny");
    let (rc, _, _) = shell_a.run_sh("\"$PATMAT_BIN\" manage who --json");
    assert_eq!(rc, 0, "bound CLI shell must reuse session");

    // Subshell & copied-env PTY B MUST NOT inherit session!
    let (rc_sub, out_sub, _) =
        shell_a.run_sh("/bin/sh -c '\"$PATMAT_BIN\" manage who --json; rc=$?; exit $rc'");
    assert_ne!(rc_sub, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&out_sub).unwrap()["error"]["code"],
        "auth_denied"
    );

    let pty_b = PtyPair::open();
    let mut shell_b = pty_b.spawn_shell(&sb, &[("PATMAT_MANAGE_SESSION", sess_id.as_str())]);
    let (rc_b, out_b, _) = shell_b.run_sh("\"$PATMAT_BIN\" manage who --json");
    assert_ne!(rc_b, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&out_b).unwrap()["error"]["code"],
        "auth_denied"
    );
    shell_b.exit_and_wait();

    // Advance +14m, run `--poll` reads -> `last_activity_ms` MUST NOT advance!
    sb.set_test_clock(2_000_000 + 14 * 60 * 1000);
    let (rc_p1, _, _) = shell_a.run_sh("\"$PATMAT_BIN\" manage who --poll --json");
    assert_eq!(rc_p1, 0);
    let (rc_p2, _, _) = shell_a.run_sh("\"$PATMAT_BIN\" manage tasks --poll --json");
    assert_eq!(rc_p2, 0);
    let (rc_p3, _, _) = shell_a.run_sh("\"$PATMAT_BIN\" manage connections --poll --json");
    assert_eq!(rc_p3, 0);
    let (rc_st, out_st, _) = shell_a.run_sh("\"$PATMAT_BIN\" manage session status --json");
    assert_eq!(rc_st, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&out_st).unwrap()["data"]["last_activity_ms"],
        2_000_000,
        "--poll reads must NOT renew 15m idle timer"
    );

    // Advance to exactly +15m -> session expires (`expired_idle`) and fails closed!
    sb.set_test_clock(2_000_000 + 15 * 60 * 1000);
    let (rc_exp, out_exp, _) = shell_a.run_sh("\"$PATMAT_BIN\" manage who --json");
    assert_ne!(rc_exp, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&out_exp).unwrap()["error"]["code"],
        "auth_denied"
    );
    shell_a.exit_and_wait();

    // 6. Private file relay non-escalation: ordinary peer `who` works over relay, ALL management
    //    methods fail closed (`auth_denied`) with zero side effects and zero relay residue!
    let _ = fs::remove_file(sb.state_dir.join("test_clock_ms.txt"));
    sb.set_auth_policy("approve");
    let relay_desc = relay_http::read_relay_descriptor(&sb.state_dir);
    let now_ms = relay_http::now_utc_ms();

    // Positive control: ordinary peer `who` works via signed relay envelope.
    let peer_who_env = relay_http::build_signed_relay_envelope(
        &relay_desc,
        relay_http::new_relay_id(),
        relay_http::new_nonce(),
        "cli",
        "who",
        HostKind::Herdr,
        Some("w1:p1".into()),
        Some(sb.herdr_alpha_sock.clone()),
        now_ms,
        now_ms + 30_000,
        json!({
            "caller": { "host": "herdr", "pane_id": "w1:p1", "socket_path": sb.herdr_alpha_sock },
            "args": {}
        }),
    );
    let peer_who_resp =
        relay_http::send_relay_envelope(&sb.state_dir, &peer_who_env, true, Duration::from_secs(5));
    assert!(
        peer_who_resp.response.get("error").is_none() || peer_who_resp.response["error"].is_null(),
        "ordinary relay who should succeed: {peer_who_resp:?}"
    );

    // Negative checks: management methods MUST fail closed over private relay!
    let deliv_before_relay = sb.herdr_deliveries().len();
    for mgmt_method in [
        "manage_authorize",
        "list_agents",
        "send_message",
        "ask_agent",
        "start_agent",
        "close_agent",
        "list_tasks",
        "resolve_delivery",
    ] {
        let env = relay_http::build_signed_relay_envelope(
            &relay_desc,
            relay_http::new_relay_id(),
            relay_http::new_nonce(),
            "manage_cli",
            mgmt_method,
            HostKind::Herdr,
            Some("w1:p1".into()),
            Some(sb.herdr_alpha_sock.clone()),
            now_ms,
            now_ms + 30_000,
            json!({}),
        );
        let resp =
            relay_http::send_relay_envelope(&sb.state_dir, &env, true, Duration::from_secs(5));
        assert!(
            resp.response["error"].is_object(),
            "private relay MUST reject management method {mgmt_method}: {resp:?}"
        );
        assert_eq!(
            resp.response["error"]["data"]["code"], "not_authorized",
            "private relay must fail closed with not_authorized for {mgmt_method}: {resp:?}"
        );
        assert_eq!(resp.response["error"]["data"]["exit_code"], 9);
    }
    assert_eq!(sb.herdr_deliveries().len(), deliv_before_relay);
    assert!(
        relay_http::wait_relay_dirs_empty(&sb.state_dir, Duration::from_secs(4)),
        "private relay must leave zero residue files"
    );
}

// ===========================================================================
// AC4: All 5 Execution CLIs Full Lifecycle + Multi-Agent Delegation & Aggregation
// ===========================================================================

#[test]
fn ac4_five_execution_clis_full_lifecycle_and_multi_delegation_aggregation() {
    let sb = AcceptanceSandbox::new("pm52ac4-");
    let _apps = sb.setup_all_four_desktop_clients("full");
    let mut mcp = sb.spawn_manage_mcp(claude::CLIENT_ID);

    // -----------------------------------------------------------------------
    // Part A: Full 8-step lifecycle on each of the 4 transcript-backed CLIs
    //         (`agy`, `codex`, `claude`, `grok`) — Start, Send/Recv, Follow-up,
    //         Steer, Native Approval & Human-Only Block Feedback, Interrupt,
    //         Result Collection, and Exit!
    // -----------------------------------------------------------------------
    let cli_specs: &[(&str, &str, &str)] = &[
        (
            "agy",
            "11111111-52a4-4444-8888-000000000001",
            "agy_transcript_full_jsonl",
        ),
        (
            "codex",
            "22222222-52a4-4444-8888-000000000002",
            "codex_rollout_jsonl",
        ),
        (
            "claude",
            "33333333-52a4-4444-8888-000000000003",
            "claude_project_jsonl",
        ),
        (
            "grok",
            "44444444-52a4-4444-8888-000000000004",
            "grok_chat_history_jsonl",
        ),
    ];

    for &(cli_kind, child_sid, expected_source) in cli_specs {
        // 1. Start independent Main Agent via `start_agent` + close cleanly (proves independent lifecycle).
        let main_name = format!("main-{cli_kind}");
        let main_started = mcp.call_ok(
            "start_agent",
            json!({
                "host": "herdr",
                "session": "alpha",
                "kind": cli_kind,
                "cwd": sb.proj_alpha.display().to_string(),
                "full_name": main_name,
                "no_prompt": true
            }),
            None,
        );
        let main_inst = main_started["instance_id"].as_str().unwrap().to_string();
        assert_eq!(main_started["kind"], cli_kind);

        // 2. Spawn Sub-Agent of this CLI from parent `alpha-lead@w1:p1` with deterministic session ID.
        sb.set_next_sid(cli_kind, child_sid);
        let child_name = format!("sub-{cli_kind}");
        let sp_out = sb.run_herdr_agent(
            &sb.herdr_alpha_sock,
            "w1:p1",
            &[
                "spawn",
                cli_kind,
                "--name",
                &child_name,
                "--cwd",
                &sb.proj_alpha.to_string_lossy(),
                "--no-prompt",
                "--json",
            ],
            None,
        );
        assert!(
            sp_out.status.success(),
            "spawn {cli_kind} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&sp_out.stdout),
            String::from_utf8_lossy(&sp_out.stderr)
        );
        let sp_data = parse_json_stdout(&sp_out)["data"].clone();
        let child_inst = sp_data["child_instance_id"].as_str().unwrap().to_string();
        let child_pane = sp_data["pane_id"].as_str().unwrap().to_string();

        // 3. Turn 1 Send/Receive (auto-result collected from real CLI schema!).
        let t1_send = mcp.call_ok(
            "send_message",
            json!({ "to": format!("instance:{child_inst}"), "body": format!("turn 1 {cli_kind}") }),
            None,
        );
        let t1_id = t1_send["id"].as_str().unwrap().to_string();
        let t1_answer = format!("AUTO_{}_T1_OK", cli_kind.to_ascii_uppercase());
        let marker_t1 = format!("[pat&mat send {t1_id}]");
        match cli_kind {
            "agy" => sb.write_agy_turn(child_sid, 0, &marker_t1, &t1_answer),
            "codex" => sb.write_codex_turn(child_sid, &sb.proj_alpha, "t1", &marker_t1, &t1_answer),
            "claude" => sb.write_claude_turn(
                child_sid,
                &sb.proj_alpha,
                "m1",
                &marker_t1,
                &t1_answer,
                false,
            ),
            "grok" => sb.write_grok_turn(child_sid, &sb.proj_alpha, &marker_t1, &t1_answer),
            _ => unreachable!(),
        }
        sb.set_herdr_status("alpha", &child_pane, "idle");
        wait_until(
            Duration::from_secs(6),
            &format!("{cli_kind} Turn 1 auto-result"),
            || {
                let r = mcp.call_ok("get_result", json!({ "id": t1_id }), None);
                r["answer"] == "answered"
                    && r["auto_result"]["body"] == t1_answer
                    && r["auto_result"]["source"] == expected_source
            },
        );

        // 4. Turn 2 Follow-up (`ask <child>`) + Steer (on `awaiting_reply`) + Native Approval + Human-Only Block Feedback!
        let t2_out = sb.run_herdr_agent(
            &sb.herdr_alpha_sock,
            "w1:p1",
            &["ask", &child_name, "--json"],
            Some(&format!("turn 2 follow-up {cli_kind}")),
        );
        assert!(t2_out.status.success());
        let t2_id = parse_json_stdout(&t2_out)["data"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        // Child pauses idle without replying -> enters `awaiting_reply` -> parent `steer` succeeds!
        sb.set_herdr_status("alpha", &child_pane, "idle");
        let steer_out = sb.run_herdr_agent(
            &sb.herdr_alpha_sock,
            "w1:p1",
            &["steer", &child_name, "--json"],
            Some(&format!("steer detail {cli_kind}")),
        );
        assert!(
            steer_out.status.success(),
            "steer {cli_kind} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&steer_out.stdout),
            String::from_utf8_lossy(&steer_out.stderr)
        );
        // Native approval block -> `peek_agent` issues `prompt_id`, `answer_dialog` unblocks!
        sb.set_herdr_status("alpha", &child_pane, "blocked");
        sb.set_herdr_screen("alpha", &child_pane, &blocking_approval_screen(cli_kind));
        sb.set_herdr_after_keys("alpha", &child_pane, &clean_herdr_idle_screen(), "working");
        let pk_appr = mcp.call_ok(
            "peek_agent",
            json!({ "to": format!("instance:{child_inst}") }),
            None,
        );
        let appr_pid = pk_appr["blocking"]["prompt_id"]
            .as_str()
            .unwrap()
            .to_string();
        let ans_appr = mcp.call_ok(
            "answer_dialog",
            json!({ "to": format!("instance:{child_inst}"), "prompt_id": appr_pid, "choice": "1" }),
            None,
        );
        assert_eq!(ans_appr["status"], "unblocked");

        // Human-only directory trust block -> `requires_human=true`, `prompt_id=null`!
        sb.set_herdr_status("alpha", &child_pane, "blocked");
        sb.set_herdr_screen("alpha", &child_pane, &human_only_trust_screen());
        let pk_trust = mcp.call_ok(
            "peek_agent",
            json!({ "to": format!("instance:{child_inst}") }),
            None,
        );
        assert_eq!(pk_trust["blocking"]["requires_human"], true);
        assert!(pk_trust["blocking"]["prompt_id"].is_null());
        sb.set_herdr_screen("alpha", &child_pane, &clean_herdr_idle_screen());
        sb.set_herdr_status("alpha", &child_pane, "working");

        // 5. Interrupt active Turn 2 cleanly preserving session!
        let int_t2 = mcp.call_ok(
            "interrupt_agent",
            json!({ "to": format!("instance:{child_inst}"), "turn": 2, "timeout_seconds": 3 }),
            None,
        );
        assert_eq!(int_t2["stop_status"], "interrupted");
        assert_eq!(int_t2["session_preserved"], true);
        let t2_res = mcp.call_tool("get_result", json!({ "id": t2_id }), None);
        assert_eq!(
            t2_res["result"]["structuredContent"]["data"]["terminal_outcome"], "interrupted",
            "expected interrupted terminal_outcome: {t2_res}"
        );

        // 6. Exit BOTH the sub-agent (`dismiss`) AND the independent Main Agent (`close_agent`) cleanly!
        let dism = sb.run_herdr_agent(
            &sb.herdr_alpha_sock,
            "w1:p1",
            &["dismiss", &child_name, "--json"],
            None,
        );
        assert!(
            dism.status.success(),
            "dismiss {cli_kind} failed: {}",
            String::from_utf8_lossy(&dism.stderr)
        );
        let cl_main = mcp.call_ok(
            "close_agent",
            json!({ "to": format!("instance:{main_inst}") }),
            None,
        );
        assert_eq!(cl_main["status"], "closed");
    }

    // -----------------------------------------------------------------------
    // Part B: Formal DeepSeek CLI (`dsh`) ACP Full 8-Step Lifecycle + Bug Fix Proof:
    //         Start (Main + Sub), Send/Recv, Follow-up, Steer, ACP Permission Block
    //         & Answer, ACP `session/cancel` Interrupt, Result Collection, AND
    //         `close_agent` on formal `dsh` Main Agent + owned `dsh` Sub-Agent cascade
    //         with ZERO pane writes (`pane_writes.log == 0`) + unmanaged `dsh` exit 12!
    // -----------------------------------------------------------------------
    let dsh_main = mcp.call_ok(
        "start_agent",
        json!({
            "host": "herdr",
            "session": "alpha",
            "kind": "dsh",
            "cwd": sb.proj_alpha.display().to_string(),
            "full_name": "main-dsh",
            "no_prompt": true
        }),
        None,
    );
    let dsh_main_inst = dsh_main["instance_id"].as_str().unwrap().to_string();

    // Formal `dsh` sub-agent spawned by `alpha-lead@w1:p1`
    let dsh_sub_out = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &[
            "spawn",
            "dsh",
            "--name",
            "sub-dsh",
            "--cwd",
            &sb.proj_alpha.to_string_lossy(),
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        dsh_sub_out.status.success(),
        "spawn dsh failed: stdout={} stderr={}",
        String::from_utf8_lossy(&dsh_sub_out.stdout),
        String::from_utf8_lossy(&dsh_sub_out.stderr)
    );
    let dsh_sub_inst = parse_json_stdout(&dsh_sub_out)["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Send/Recv (ACP auto-result), Follow-up, ACP Approval Block + Answer, ACP Interrupt!
    let dsh_s1 = mcp.call_ok(
        "send_message",
        json!({ "to": format!("instance:{dsh_main_inst}"), "body": "DIRECTIVE:ANSWER DSH_MAIN_T1_OK" }),
        None,
    );
    let dsh_s1_id = dsh_s1["id"].as_str().unwrap().to_string();
    wait_until(
        Duration::from_secs(8),
        "dsh Main Agent T1 ACP auto-result",
        || {
            let r = mcp.call_ok("get_result", json!({ "id": dsh_s1_id }), None);
            r["answer"] == "answered"
                && r["auto_result"]["body"] == "DSH_MAIN_T1_OK"
                && r["auto_result"]["source"] == "dsh_acp_events"
        },
    );

    // ACP approval block (`DIRECTIVE:PERMISSION`) -> `peek_agent` + `answer_dialog`!
    let dsh_perm = mcp.call_ok(
        "send_message",
        json!({ "to": format!("instance:{dsh_main_inst}"), "body": "DIRECTIVE:PERMISSION ANSWER=DSH_PERM_APPROVED_52" }),
        None,
    );
    let dsh_perm_id = dsh_perm["id"].as_str().unwrap().to_string();
    let mut dsh_prompt_id = String::new();
    wait_until(
        Duration::from_secs(8),
        "dsh ACP approval block visible via peek_agent",
        || {
            let pk = mcp.call_ok(
                "peek_agent",
                json!({ "to": format!("instance:{dsh_main_inst}") }),
                None,
            );
            if let Some(pid) = pk["blocking"]["prompt_id"].as_str() {
                dsh_prompt_id = pid.to_string();
                true
            } else {
                false
            }
        },
    );
    let dsh_ans = mcp.call_ok(
        "answer_dialog",
        json!({ "to": format!("instance:{dsh_main_inst}"), "prompt_id": dsh_prompt_id, "choice": "yes" }),
        None,
    );
    assert_eq!(dsh_ans["status"], "unblocked");
    wait_until(
        Duration::from_secs(8),
        "dsh post-approval ACP result",
        || {
            let r = mcp.call_ok("get_result", json!({ "id": dsh_perm_id }), None);
            r["answer"] == "answered" && r["auto_result"]["body"] == "DSH_PERM_APPROVED_52"
        },
    );

    // ACP `session/cancel` interrupt on active `DIRECTIVE:SLOW` turn preserving session!
    let dsh_slow = mcp.call_ok(
        "send_message",
        json!({ "to": format!("instance:{dsh_main_inst}"), "body": "DIRECTIVE:SLOW 15000" }),
        None,
    );
    let dsh_slow_id = dsh_slow["id"].as_str().unwrap().to_string();
    let dsh_int = mcp.call_ok(
        "interrupt_agent",
        json!({ "to": format!("instance:{dsh_main_inst}"), "timeout_seconds": 5 }),
        None,
    );
    assert_eq!(
        dsh_int["stop_status"], "interrupted",
        "dsh ACP interrupt: {dsh_int}"
    );
    assert_eq!(dsh_int["session_preserved"], true);
    let dsh_slow_res = mcp.call_tool("get_result", json!({ "id": dsh_slow_id }), None);
    assert_eq!(
        dsh_slow_res["result"]["structuredContent"]["data"]["result_status"], "interrupted",
        "dsh slow interrupted result: {dsh_slow_res}"
    );

    // `dsh` sub-agent follow-up (`ask`) + `steer` on `awaiting_reply` + formal `close_agent` on BOTH
    // formal `dsh` sub-agent AND formal `dsh` Main Agent (proves #38/#45 integration fix!).
    let dsh_sub_t1 = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &["ask", "sub-dsh", "--json"],
        Some("DIRECTIVE:AWAIT_STEER"),
    );
    assert!(dsh_sub_t1.status.success());
    let dsh_sub_t1_id = parse_json_stdout(&dsh_sub_t1)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    wait_until(
        Duration::from_secs(8),
        "dsh sub-agent enters awaiting_reply",
        || {
            let r = mcp.call_tool("get_result", json!({ "id": dsh_sub_t1_id }), None);
            r["result"]["structuredContent"]["data"]["turn_state"] == "awaiting_reply"
        },
    );
    let dsh_steer = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &["steer", "sub-dsh", "--json"],
        Some("STEER_REPLY:DSH_SUB_STEER_OK"),
    );
    assert!(
        dsh_steer.status.success(),
        "dsh steer failed: {}",
        String::from_utf8_lossy(&dsh_steer.stderr)
    );
    wait_until(
        Duration::from_secs(8),
        "dsh sub-agent steer explicit reply",
        || {
            let r = mcp.call_tool("get_result", json!({ "id": dsh_sub_t1_id }), None);
            let d = &r["result"]["structuredContent"]["data"];
            d["answer"] == "answered" && d["reply"]["body"] == "DSH_SUB_STEER_OK"
        },
    );

    // Close formal ACP `dsh` sub-agent via `close_agent`!
    let cl_dsh_sub = mcp.call_ok(
        "close_agent",
        json!({ "to": format!("instance:{dsh_sub_inst}") }),
        None,
    );
    assert_eq!(
        cl_dsh_sub["status"], "closed",
        "formal dsh sub-agent close_agent must succeed: {cl_dsh_sub}"
    );

    // Negative check: unmanaged raw `dsh` pane (not launched via ACP) MUST STILL fail closed exit 12!
    sb.mutate_herdr_state(|doc| {
        doc["sessions"]["alpha"]["agents"].as_array_mut().unwrap().push(json!({
            "pane_id": "w1:p88",
            "name": "raw-unmanaged-dsh",
            "agent": "dsh",
            "agent_status": "idle",
            "cwd": sb.proj_alpha.display().to_string(),
            "tab_id": "tab-raw-dsh",
            "terminal_id": "term_raw_dsh",
            "state_change_seq": 1,
            "agent_session": { "agent": "dsh", "kind": "id", "source": "herdr:dsh", "value": "raw-dsh-sess" },
            "tokens": { "name": "raw-unmanaged-dsh", "short": "RawDsh" }
        }));
    });
    let raw_dsh_cl = mcp.call_tool("close_agent", json!({ "to": "raw-unmanaged-dsh" }), None);
    assert_eq!(raw_dsh_cl["result"]["isError"], true);
    assert_eq!(
        raw_dsh_cl["result"]["structuredContent"]["error"]["code"], "client_unsupported",
        "unmanaged raw dsh pane MUST still fail closed with client_unsupported: {raw_dsh_cl}"
    );
    sb.remove_herdr_agent("alpha", "w1:p88");

    // -----------------------------------------------------------------------
    // Part C: Single Management Conversation Delegating Individually to All 5 CLIs
    //         Aggregating Out-of-Order Replies, Auto-Results, Late Correction
    //         (Without Double-Advancing), and Partial Failure!
    // -----------------------------------------------------------------------
    // Launch fresh targets for agy, codex, claude, grok (reusing live `main-dsh` as 5th target!).
    let mut del_targets: HashMap<&str, (String, String, String)> = HashMap::new();
    for &(cli_kind, sid) in &[
        ("agy", "aaaa1111-52c4-4444-8888-000000000001"),
        ("codex", "bbbb2222-52c4-4444-8888-000000000002"),
        ("claude", "cccc3333-52c4-4444-8888-000000000003"),
        ("grok", "dddd4444-52c4-4444-8888-000000000004"),
    ] {
        sb.set_next_sid(cli_kind, sid);
        let st = mcp.call_ok(
            "start_agent",
            json!({
                "host": "herdr",
                "session": "alpha",
                "kind": cli_kind,
                "cwd": sb.proj_alpha.display().to_string(),
                "full_name": format!("team-{cli_kind}"),
                "no_prompt": true
            }),
            None,
        );
        del_targets.insert(
            cli_kind,
            (
                st["instance_id"].as_str().unwrap().to_string(),
                st["pane_id"].as_str().unwrap().to_string(),
                sid.to_string(),
            ),
        );
    }

    // Dispatch 5 individual tasks sequentially from ONE management entry:
    //   1. agy -> explicit `ask_agent` (finishes LAST, out-of-order!)
    //   2. codex -> `send_message` auto-result + differing LATE explicit `reply` correction!
    //   3. dsh -> `send_message` ACP auto-result (finishes FAST!)
    //   4. claude -> `send_message` PARTIAL FAILURE (`isApiErrorMessage` -> `failed`)!
    //   5. grok -> `send_message` auto-result (finishes FIRST, out-of-order!)
    let id_agy = mcp.call_ok(
        "ask_agent",
        json!({ "to": format!("instance:{}", del_targets["agy"].0), "subject": "Team AGY", "body": "agy review" }),
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_string();
    let id_codex = mcp.call_ok(
        "send_message",
        json!({ "to": format!("instance:{}", del_targets["codex"].0), "subject": "Team Codex", "body": "codex fix" }),
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_string();
    let id_dsh = mcp.call_ok(
        "send_message",
        json!({ "to": format!("instance:{dsh_main_inst}"), "subject": "Team DSH", "body": "DIRECTIVE:ANSWER TEAM_DSH_OK" }),
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_string();
    let id_claude = mcp.call_ok(
        "send_message",
        json!({ "to": format!("instance:{}", del_targets["claude"].0), "subject": "Team Claude", "body": "claude test" }),
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_string();
    let id_grok = mcp.call_ok(
        "send_message",
        json!({ "to": format!("instance:{}", del_targets["grok"].0), "subject": "Team Grok", "body": "grok audit" }),
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Complete in SCRAMBLED / OUT-OF-ORDER sequence: grok (5) -> claude fail (4) -> dsh (3) -> codex auto+late correction (2) -> agy explicit (1)!
    sb.write_grok_turn(
        &del_targets["grok"].2,
        &sb.proj_alpha,
        &format!("[pat&mat send {id_grok}]"),
        "TEAM_GROK_FIRST_OUT_OF_ORDER",
    );
    sb.set_herdr_status("alpha", &del_targets["grok"].1, "idle");

    sb.write_claude_turn(
        &del_targets["claude"].2,
        &sb.proj_alpha,
        "msg-team-fail",
        &format!("[pat&mat send {id_claude}]"),
        "API 500 simulated partial failure",
        true,
    );
    sb.set_herdr_status("alpha", &del_targets["claude"].1, "idle");

    sb.write_codex_turn(
        &del_targets["codex"].2,
        &sb.proj_alpha,
        "turn-team-cdx",
        &format!("[pat&mat send {id_codex}]"),
        "TEAM_CODEX_INITIAL_AUTO",
    );
    sb.set_herdr_status("alpha", &del_targets["codex"].1, "idle");

    wait_until(
        Duration::from_secs(8),
        "grok, claude-fail, dsh, codex auto outcomes settled",
        || {
            let rg = mcp.call_tool("get_result", json!({ "id": id_grok }), None);
            let rc = mcp.call_tool("get_result", json!({ "id": id_claude }), None);
            let rd = mcp.call_tool("get_result", json!({ "id": id_dsh }), None);
            let rx = mcp.call_tool("get_result", json!({ "id": id_codex }), None);
            let dg = &rg["result"]["structuredContent"]["data"];
            let dc = &rc["result"]["structuredContent"]["data"];
            let dd = &rd["result"]["structuredContent"]["data"];
            let dx = &rx["result"]["structuredContent"]["data"];
            dg["result_availability"] == "available"
                && dc["result_availability"] == "failed"
                && dd["result_availability"] == "available"
                && dx["result_availability"] == "available"
        },
    );

    // Dispatch a follow-up Turn 2 to Codex BEFORE Turn 1's late explicit `reply` correction arrives,
    // proving late correction supersedes Turn 1 with discrepancy trace preserved AND does NOT
    // double-advance or prematurely complete Turn 2!
    let id_codex_t2 = mcp.call_ok(
        "send_message",
        json!({ "to": format!("instance:{}", del_targets["codex"].0), "subject": "Team Codex T2", "body": "codex followup t2" }),
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Now Codex sends a DIFFERING late explicit `reply` correction for Turn 1 -> explicit reply supersedes
    // auto-result with discrepancy trace preserved AND leaves Turn 2 strictly pending/in-flight!
    let cdx_late = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        &del_targets["codex"].1,
        &["reply", &id_codex, "--json"],
        Some("TEAM_CODEX_CORRECTED_EXPLICIT"),
    );
    assert!(cdx_late.status.success());
    let cdx_after_corr = mcp.call_ok("get_result", json!({ "id": id_codex }), None);
    assert_eq!(
        cdx_after_corr["reply"]["body"],
        "TEAM_CODEX_CORRECTED_EXPLICIT"
    );
    assert_eq!(
        cdx_after_corr["auto_result"]["body"],
        "TEAM_CODEX_INITIAL_AUTO"
    );
    assert_eq!(cdx_after_corr["result_source"], "explicit_reply_corrected");
    assert_eq!(
        cdx_after_corr["discrepancy"]["detected"], true,
        "late correction must record discrepancy trace: {cdx_after_corr}"
    );
    assert!(
        cdx_after_corr["discrepancy"]["revisions"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "late correction must preserve revision history: {cdx_after_corr}"
    );
    // Turn 2 must NOT have been double-advanced by Turn 1's late correction!
    let t2_mid = mcp.call_tool("get_result", json!({ "id": id_codex_t2 }), None);
    assert_eq!(
        t2_mid["result"]["structuredContent"]["data"]["answer"], "pending",
        "Turn 1 late correction must NOT double-advance Turn 2: {t2_mid}"
    );
    sb.write_codex_turn(
        &del_targets["codex"].2,
        &sb.proj_alpha,
        "turn-team-cdx-2",
        &format!("[pat&mat send {id_codex_t2}]"),
        "TEAM_CODEX_T2_OK",
    );
    sb.set_herdr_status("alpha", &del_targets["codex"].1, "idle");
    wait_until(
        Duration::from_secs(6),
        "codex Turn 2 completes independently",
        || {
            let r = mcp.call_tool("get_result", json!({ "id": id_codex_t2 }), None);
            r["result"]["structuredContent"]["data"]["auto_result"]["body"] == "TEAM_CODEX_T2_OK"
        },
    );

    // Finally AGY explicit `reply` arrives LAST (out-of-order).
    assert!(
        sb.run_herdr_agent(
            &sb.herdr_alpha_sock,
            &del_targets["agy"].1,
            &["reply", &id_agy, "--json"],
            Some("TEAM_AGY_LAST_EXPLICIT")
        )
        .status
        .success()
    );

    // Aggregate verification across all 5 delegated tasks:
    assert_eq!(
        mcp.call_ok("get_result", json!({ "id": id_agy }), None)["reply"]["body"],
        "TEAM_AGY_LAST_EXPLICIT"
    );
    assert_eq!(
        mcp.call_ok("get_result", json!({ "id": id_codex }), None)["reply"]["body"],
        "TEAM_CODEX_CORRECTED_EXPLICIT"
    );
    assert_eq!(
        mcp.call_ok("get_result", json!({ "id": id_dsh }), None)["auto_result"]["body"],
        "TEAM_DSH_OK"
    );
    let claude_final = mcp.call_tool("get_result", json!({ "id": id_claude }), None);
    assert_eq!(
        claude_final["result"]["structuredContent"]["data"]["result_availability"],
        "failed"
    );
    assert_eq!(
        claude_final["result"]["structuredContent"]["data"]["auto_result"]["kind"],
        "failed"
    );
    assert_eq!(
        mcp.call_ok("get_result", json!({ "id": id_grok }), None)["auto_result"]["body"],
        "TEAM_GROK_FIRST_OUT_OF_ORDER"
    );

    // Close formal `dsh` Main Agent via `close_agent` (proves full Main Agent exit via ACP!),
    // verify parent-to-formal-dsh-sub-agent cascade via `close_agent --force`,
    // and close all 4 other team targets, then verify ZERO pane writes to `dsh` (`pane_writes.log == 0`)!
    let cl_dsh_main = mcp.call_ok(
        "close_agent",
        json!({ "to": format!("instance:{dsh_main_inst}") }),
        None,
    );
    assert_eq!(
        cl_dsh_main["status"], "closed",
        "formal dsh Main Agent close_agent must succeed: {cl_dsh_main}"
    );

    // Spawn a formal ACP `dsh` sub-agent under `team-agy` and prove parent `close_agent`
    // inspects and cascades cleanup cleanly through `dsh::close_formal_or_host`!
    let (agy_team_inst, agy_team_pane, _) = del_targets["agy"].clone();
    sb.set_herdr_status("alpha", &agy_team_pane, "idle");
    let casc_sub_out = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        &agy_team_pane,
        &[
            "spawn",
            "dsh",
            "--name",
            "sub-dsh-casc",
            "--cwd",
            &sb.proj_alpha.to_string_lossy(),
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        casc_sub_out.status.success(),
        "spawn cascade dsh sub failed: stdout={} stderr={}",
        String::from_utf8_lossy(&casc_sub_out.stdout),
        String::from_utf8_lossy(&casc_sub_out.stderr)
    );
    let casc_sub_inst = parse_json_stdout(&casc_sub_out)["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let casc_closed = mcp.call_ok(
        "close_agent",
        json!({ "to": format!("instance:{agy_team_inst}") }),
        None,
    );
    assert_eq!(
        casc_closed["status"], "closed",
        "parent owning idle formal dsh sub-agent must inspect via ACP and cascade cleanly: {casc_closed}"
    );
    assert_eq!(casc_closed["all_succeeded"], true);
    assert!(
        casc_closed["subagent_outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["instance_id"] == casc_sub_inst && s["outcome"] == "closed"),
        "subagent_outcomes must record closed formal dsh child {casc_sub_inst}: {casc_closed}"
    );
    let post_casc_who = mcp.call_ok("list_agents", json!({}), None);
    let post_casc_agents = post_casc_who["agents"].as_array().unwrap();
    assert!(
        !post_casc_agents
            .iter()
            .any(|a| a["instance_id"] == casc_sub_inst),
        "cascaded formal dsh sub-agent must be gone from roster"
    );

    for (kind, (inst_id, pane_id, _)) in &del_targets {
        if *kind == "agy" {
            continue;
        }
        sb.set_herdr_status("alpha", pane_id, "idle");
        let r = mcp.call_ok(
            "close_agent",
            json!({ "to": format!("instance:{inst_id}") }),
            None,
        );
        assert_eq!(r["status"], "closed");
    }
    assert_eq!(
        sb.pane_write_spy_count(),
        0,
        "dsh ACP lifecycle MUST incur ZERO pane text/key/screen operations"
    );
    mcp.close();
}

// ===========================================================================
// AC5: Lost-ID Cross-Entry Recovery, Delivery Unknown (All 3 Modes),
//      Bystander Non-Consumption, and Full-Tree Sensitive-Data Leak Scan
// ===========================================================================

#[test]
fn ac5_cross_entry_recovery_delivery_unknown_bystander_and_zero_leak_scan() {
    let sb = AcceptanceSandbox::new("pm52ac5-");
    let _apps = sb.setup_all_four_desktop_clients("full");

    // Read all 4 real credential tokens up front so we can verify ZERO leakage outside `credentials/*.token`!
    let mut cred_tokens: Vec<String> = Vec::new();
    for cid in [
        antigravity::CLIENT_ID,
        codex::CODEX_CLIENT_ID,
        deepseek::CLIENT_ID,
        claude::CLIENT_ID,
    ] {
        let p = sb
            .state_dir
            .join("credentials")
            .join(format!("{cid}.token"));
        cred_tokens.push(fs::read_to_string(&p).unwrap().trim().to_string());
    }

    // -----------------------------------------------------------------------
    // 1. Create all 3 task kinds from Entry A (`claude-desktop` + parent + peer),
    //    then DISCARD Entry A (simulating lost window & forgotten IDs!).
    // -----------------------------------------------------------------------
    let mut entry_a = sb.spawn_manage_mcp(claude::CLIENT_ID);

    // Kind 1: Management delegation (`management_ask`)
    let mgmt_task = entry_a.call_ok(
        "ask_agent",
        json!({ "to": "herdr/alpha/worker@w1:p2", "subject": "AC5 mgmt work", "body": "MGMT_UNIQUE_BODY_52" }),
        None,
    );
    let mgmt_id = mgmt_task["id"].as_str().unwrap().to_string();
    assert!(
        sb.run_herdr_agent(
            &sb.herdr_alpha_sock,
            "w1:p2",
            &["reply", &mgmt_id, "--json"],
            Some("MGMT_UNIQUE_REPLY_52")
        )
        .status
        .success()
    );
    sb.set_herdr_status("alpha", "w1:p2", "idle");

    // Kind 2: Parent-child task (`parent_spawn_prompt` / `parent_child_ask`)
    let sp_out = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--name",
            "sub-ac5",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp_out.status.success());
    let sub_pane = parse_json_stdout(&sp_out)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    let pc_out = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &["ask", "sub-ac5", "-s", "AC5 child task", "--json"],
        Some("CHILD_UNIQUE_BODY_52"),
    );
    assert!(pc_out.status.success());
    let child_ask_id = parse_json_stdout(&pc_out)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Kind 3: Ordinary peer Q&A (`peer_ask`) — also tests bystander non-consumption!
    // Block initiator `w1:p1` temporarily with a draft so reply notification stays queued/pending!
    let peer_out = sb.run_herdr_agent(
        &sb.herdr_alpha_sock,
        "w1:p1",
        &["ask", "worker", "-s", "AC5 peer qa", "--json"],
        Some("PEER_UNIQUE_BODY_52"),
    );
    assert!(peer_out.status.success());
    let peer_ask_id = parse_json_stdout(&peer_out)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_herdr_screen("alpha", "w1:p1", &draft_screen_with_canary(DRAFT_CANARY_52));
    assert!(
        sb.run_herdr_agent(
            &sb.herdr_alpha_sock,
            "w1:p2",
            &["reply", &peer_ask_id, "--json"],
            Some("PEER_UNIQUE_REPLY_52")
        )
        .status
        .success()
    );
    sb.set_herdr_status("alpha", "w1:p2", "idle");

    // Enqueue an unstarted task on `hc/app/worker@t2` (held via native hc working state) to cancel from Entry B!
    sb.set_hc_status("t2", "working");
    let unstarted_id = entry_a.call_ok(
        "send_message",
        json!({ "to": "hc/app/worker@t2", "subject": "AC5 cancel me", "body": "unstarted queued item" }),
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Close Entry A completely (original conversation & IDs "lost")!
    entry_a.close();

    // -----------------------------------------------------------------------
    // 2. From Entry B (`antigravity-desktop` MCP + CLI), filter across ALL 3 task kinds,
    //    read details on demand, cancel unstarted item, and prove bystander non-consumption!
    // -----------------------------------------------------------------------
    let mut entry_b = sb.spawn_manage_mcp(antigravity::CLIENT_ID);
    let all_tasks = entry_b.call_ok("list_tasks", json!({ "limit": 50 }), None);
    let rows = all_tasks["tasks"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|r| r["id"] == mgmt_id && r["task_kind"] == "management_ask"),
        "expected management_ask {mgmt_id} in {all_tasks}"
    );
    assert!(
        rows.iter()
            .any(|r| r["id"] == child_ask_id && r["task_kind"] == "parent_child_ask"),
        "expected parent_child_ask {child_ask_id} in {all_tasks}"
    );
    assert!(
        rows.iter()
            .any(|r| r["id"] == peer_ask_id && r["task_kind"] == "peer_ask"),
        "expected peer_ask {peer_ask_id} in {all_tasks}"
    );
    // Summary listing MUST NOT leak full reply bodies!
    let summary_text = all_tasks.to_string();
    assert!(!summary_text.contains("MGMT_UNIQUE_REPLY_52"));
    assert!(!summary_text.contains("PEER_UNIQUE_REPLY_52"));

    // Filter specifically by kind (`peer_ask`, `parent_child_ask`, `management_ask`) & project!
    let peer_only = entry_b.call_ok("list_tasks", json!({ "kind": "peer_ask" }), None);
    assert!(
        peer_only["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["task_kind"] == "peer_ask")
    );
    assert!(
        peer_only["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == peer_ask_id)
    );

    // Bystander Entry B reads `peer_ask_id` detail via `get_result` -> MUST NOT consume initiator's notification!
    let bystander_read = entry_b.call_ok("get_result", json!({ "id": peer_ask_id }), None);
    assert_eq!(bystander_read["reply"]["body"], "PEER_UNIQUE_REPLY_52");
    assert_eq!(bystander_read["from"]["address"], "alpha-lead@w1:p1");

    // Verify original initiator's success notification STILL delivers once initiator's draft clears!
    sb.set_herdr_screen("alpha", "w1:p1", &clean_herdr_idle_screen());
    wait_until(
        Duration::from_secs(6),
        "initiator receives notification after bystander read",
        || {
            sb.herdr_deliveries().iter().any(|d| {
                d["pane"] == "w1:p1" && d["text"].as_str().is_some_and(|t| t.contains(&peer_ask_id))
            })
        },
    );

    // Cancel unstarted task discovered via `list_tasks`!
    let cancel_res = entry_b.call_ok("cancel_task", json!({ "id": unstarted_id }), None);
    assert_eq!(cancel_res["queue_state"], "cancelled");
    sb.set_hc_status("t2", "idle");
    sb.set_hc_screen("t2", "› Ask anything...\n");
    // Complete child ask cleanly.
    assert!(
        sb.run_herdr_agent(
            &sb.herdr_alpha_sock,
            &sub_pane,
            &["reply", &child_ask_id, "--json"],
            Some("CHILD_REPLY_52")
        )
        .status
        .success()
    );
    sb.set_herdr_status("alpha", &sub_pane, "idle");

    // -----------------------------------------------------------------------
    // 3. `delivery_unknown` target-only pause + ALL 3 human resolution modes
    //    (`confirm_received`, `abandon`, confirmed `redispatch` with linked new ID)!
    // -----------------------------------------------------------------------
    // Trigger `delivery_unknown` on `herdr/alpha/worker@w1:p2` (Target X).
    sb.arm_herdr_stalled_once("alpha", "w1:p2");
    let unk1_resp = entry_b.call_tool(
        "send_message",
        json!({ "to": "herdr/alpha/worker@w1:p2", "body": "unknown-branch-1-confirm-received" }),
        None,
    );
    let unk1_id = unk1_resp["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .or_else(|| unk1_resp["result"]["structuredContent"]["error"]["data"]["id"].as_str())
        .unwrap()
        .to_string();

    // Target X queue is paused, while Target Y (`herdr/beta/worker@w1:p2`) continues delivering normally!
    let target_y_send = entry_b.call_ok(
        "send_message",
        json!({ "to": "herdr/beta/worker@w1:p2", "body": "target Y unaffected by Target X pause" }),
        None,
    );
    assert_eq!(target_y_send["delivery"], "delivered");
    sb.set_herdr_status("beta", "w1:p2", "idle");

    // Branch 1: `confirm_received` (records human decision separately; `host_receipt_recorded == false`, unpauses).
    let r_confirm = entry_b.call_ok(
        "resolve_delivery",
        json!({ "id": unk1_id, "action": "confirm_received", "note": "human checked screen" }),
        None,
    );
    assert_eq!(
        r_confirm["resolution"]["human_decision"],
        "confirm_received"
    );
    assert_eq!(r_confirm["host_receipt_recorded"], false);
    assert_eq!(r_confirm["target_unpaused"], true);
    sb.set_herdr_status("alpha", "w1:p2", "idle");

    // Branch 2: `abandon` on `hc/app/worker@t2`.
    sb.arm_hc_unknown_once("t2");
    let unk2_resp = entry_b.call_tool(
        "send_message",
        json!({ "to": "hc/app/worker@t2", "body": "unknown-branch-2-abandon" }),
        None,
    );
    let unk2_id = unk2_resp["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .or_else(|| unk2_resp["result"]["structuredContent"]["error"]["data"]["id"].as_str())
        .unwrap()
        .to_string();
    let r_abandon = entry_b.call_ok(
        "resolve_delivery",
        json!({ "id": unk2_id, "action": "abandon", "note": "human abandoned" }),
        None,
    );
    assert_eq!(r_abandon["resolution"]["human_decision"], "abandon");
    assert_eq!(r_abandon["host_receipt_recorded"], false);
    assert_eq!(r_abandon["target_unpaused"], true);
    sb.set_hc_status("t2", "idle");

    // Branch 3: `redispatch` — first WITHOUT explicit confirmation (rejected!), then WITH both flags!
    // Also enqueue a dependent subsequent item behind it to prove confirmed redispatch delivers FIRST!
    sb.arm_herdr_stalled_once("alpha", "w1:p2");
    let unk3_resp = entry_b.call_tool(
        "send_message",
        json!({ "to": "herdr/alpha/worker@w1:p2", "body": "REDISPATCH_ITEM_FIRST_52" }),
        None,
    );
    let unk3_id = unk3_resp["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .or_else(|| unk3_resp["result"]["structuredContent"]["error"]["data"]["id"].as_str())
        .unwrap()
        .to_string();
    let dep_queued = entry_b.call_ok(
        "send_message",
        json!({ "to": "herdr/alpha/worker@w1:p2", "body": "DEPENDENT_ITEM_SECOND_52" }),
        None,
    );
    assert_eq!(dep_queued["delivery"], "queued");

    // Missing explicit confirmation -> REJECTED (`invalid_argument`)!
    let unconfirmed_rd = entry_b.call_tool(
        "resolve_delivery",
        json!({ "id": unk3_id, "action": "redispatch", "confirm_not_received": true }),
        None,
    );
    assert_eq!(unconfirmed_rd["result"]["isError"], true);
    assert_eq!(
        unconfirmed_rd["result"]["structuredContent"]["error"]["code"],
        "invalid_argument"
    );

    // Confirmed `redispatch` -> allocates linked NEW ID and delivers BEFORE `DEPENDENT_ITEM_SECOND_52`!
    let r_redispatch = entry_b.call_ok(
        "resolve_delivery",
        json!({
            "id": unk3_id,
            "action": "redispatch",
            "confirm_not_received": true,
            "user_confirmed": true,
            "note": "human confirmed not received & approved redispatch"
        }),
        None,
    );
    assert_eq!(r_redispatch["resolution"]["human_decision"], "redispatch");
    assert_eq!(r_redispatch["host_receipt_recorded"], false);
    let new_id = r_redispatch["resolution"]["redispatched_id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected redispatched_id: {r_redispatch}"))
        .to_string();
    assert_ne!(new_id, unk3_id);

    // Duplicate `resolve_delivery` call MUST fail closed (`operation_conflict`, zero second redispatch)!
    let dup_rd = entry_b.call_tool(
        "resolve_delivery",
        json!({
            "id": unk3_id,
            "action": "redispatch",
            "confirm_not_received": true,
            "user_confirmed": true
        }),
        None,
    );
    assert_eq!(dup_rd["result"]["isError"], true);
    assert_eq!(
        dup_rd["result"]["structuredContent"]["error"]["code"],
        "operation_conflict"
    );

    // Verify `REDISPATCH_ITEM_FIRST_52` delivered first, then mark idle and verify dependent item follows!
    wait_until(
        Duration::from_secs(6),
        "confirmed redispatch item delivered",
        || {
            sb.herdr_deliveries().iter().any(|d| {
                d["pane"] == "w1:p2"
                    && d["text"].as_str().is_some_and(|t| {
                        t.contains("REDISPATCH_ITEM_FIRST_52") && t.contains(&new_id)
                    })
            })
        },
    );
    sb.set_herdr_status("alpha", "w1:p2", "idle");
    wait_until(
        Duration::from_secs(6),
        "dependent queued item delivered after redispatch",
        || {
            sb.herdr_deliveries().iter().any(|d| {
                d["pane"] == "w1:p2"
                    && d["text"]
                        .as_str()
                        .is_some_and(|t| t.contains("DEPENDENT_ITEM_SECOND_52"))
            })
        },
    );
    let deliveries_p2: Vec<String> = sb
        .herdr_deliveries()
        .into_iter()
        .filter(|d| d["pane"] == "w1:p2")
        .filter_map(|d| d["text"].as_str().map(str::to_string))
        .collect();
    let idx_first = deliveries_p2
        .iter()
        .position(|t| t.contains("REDISPATCH_ITEM_FIRST_52"))
        .unwrap();
    let idx_second = deliveries_p2
        .iter()
        .position(|t| t.contains("DEPENDENT_ITEM_SECOND_52"))
        .unwrap();
    assert!(
        idx_first < idx_second,
        "confirmed redispatch MUST deliver before dependent queued items ({idx_first} < {idx_second})"
    );

    // -----------------------------------------------------------------------
    // 4. Plant screen, draft, and dialog canaries across peek/answer/close, then
    //    run FULL-TREE BYTE-LEVEL SENSITIVE-DATA LEAK SCAN (live WAL + VACUUM INTO
    //    + post-stop checkpoint + logs + MCP log)!
    // -----------------------------------------------------------------------
    sb.set_herdr_status("beta", "w1:p2", "blocked");
    sb.set_herdr_screen(
        "beta",
        "w1:p2",
        &format!(
            "{SCREEN_CANARY_52}\n{}",
            blocking_approval_screen(DIALOG_CANARY_52)
        ),
    );
    sb.set_herdr_after_keys(
        "beta",
        "w1:p2",
        &draft_screen_with_canary(DRAFT_CANARY_52),
        "idle",
    );
    let pk_can = entry_b.call_ok(
        "peek_agent",
        json!({ "to": "herdr/beta/worker@w1:p2" }),
        None,
    );
    let can_pid = pk_can["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = entry_b.call_ok(
        "answer_dialog",
        json!({ "to": "herdr/beta/worker@w1:p2", "prompt_id": can_pid, "choice": "1" }),
        None,
    );
    // Close preview while unsent CJK draft is on screen -> must NOT leak draft canary!
    let cl_prev = entry_b.call_tool(
        "close_agent",
        json!({ "to": "herdr/beta/worker@w1:p2" }),
        None,
    );
    assert!(!cl_prev.to_string().contains(DRAFT_CANARY_52));
    assert!(!cl_prev.to_string().contains(SCREEN_CANARY_52));
    assert!(!cl_prev.to_string().contains(DIALOG_CANARY_52));
    entry_b.close();

    // Online `VACUUM INTO` snapshot while daemon is still running (with active WAL/SHM).
    let backup_db = sb.state_dir.join("backup-online.sqlite3");
    {
        let store = Store::open(&sb.state_dir, relay_http::now_utc_ms()).unwrap();
        let backup_str = backup_db.to_string_lossy().into_owned();
        store
            .connection()
            .execute("VACUUM INTO ?1", [backup_str.as_str()])
            .expect("online SQLite VACUUM INTO backup should succeed");
        assert!(backup_db.exists());
    }

    let scan_tree = |phase: &str| {
        let mut files = Vec::new();
        collect_all_files(&sb.state_dir, &mut files);
        if sb.mcp_log.exists() {
            files.push(sb.mcp_log.clone());
        }
        for path in &files {
            let bytes = fs::read(path).unwrap_or_default();
            // Screen, draft, dialog, and dsh API key canaries MUST have ZERO hits ANYWHERE!
            for (label, canary) in [
                ("screen_canary", SCREEN_CANARY_52),
                ("draft_canary", DRAFT_CANARY_52),
                ("dialog_canary", DIALOG_CANARY_52),
                ("dsh_secret_canary", DSH_SECRET_CANARY),
            ] {
                assert!(
                    !bytes_contain(&bytes, canary.as_bytes()),
                    "[{phase}] LEAK DETECTED: {label} found in {}",
                    path.display()
                );
            }
            // Desktop credential tokens MUST ONLY exist inside `credentials/*.token`!
            let is_cred_file = path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some("credentials")
                && path.extension().and_then(|e| e.to_str()) == Some("token");
            if !is_cred_file {
                for tok in &cred_tokens {
                    assert!(
                        !bytes_contain(&bytes, tok.as_bytes()),
                        "[{phase}] CREDENTIAL LEAK in {}",
                        path.display()
                    );
                }
            }
        }
    };

    // Phase A: live scan with WAL + SHM + online VACUUM INTO backup + logs.
    scan_tree("live-with-wal");
    // Phase B: post-stop scan after WAL checkpoint.
    sb.stop_daemon();
    scan_tree("post-stop-checkpointed");
}
