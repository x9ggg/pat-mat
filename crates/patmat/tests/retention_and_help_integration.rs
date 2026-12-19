//! End-to-end Rust integration tests for Issue #33 (`[30] 个人数据保留与帮助`).
//!
//! Covers:
//! 1. Configurable `[retention]` in `config.toml` wired into daemon startup cleanup, preserving
//!    `long_term_cards` and active `management_clients`, with 0 SQLite FK violations and safe
//!    fallback on invalid `config.toml`.
//! 2. End-to-end zero-persistence canary verification across SQLite, `-wal`, `-shm`,
//!    `daemon.log`, `PATMAT_MCP_LOG`, and migration `backups/state-v*.sqlite3`, plus persistence
//!    allowlist rejection of forbidden screen/answer keys.
//! 3. Upgrade (`patmat install`) preservation of custom presets, `long_term_cards`, unexpired
//!    history, and active pairings; default `patmat uninstall` zero personal-data deletion +
//!    `Left in place:` (text & `--json`) + zero-write `--dry-run`; explicit `--purge-data`
//!    preview, live-daemon fail-closed guard, symlink safety, and real-HOME isolation under
//!    `PATMAT_TEST_MODE=1`.
//! 4. Subcommand `--help` / `-h` across all CLI/manage/daemon subcommands (zero daemon wake, zero
//!    stdin hang, failure examples, stdin `--body -` heredoc spec), `--` separator boundaries, and
//!    `patmat doctor --no-start` on-demand `docs/troubleshooting.md` reference.

#![cfg(feature = "test-support")]

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use patmat_core::envelope::SubjectSource;
use patmat_core::error::{validate_persisted_evidence_json, validate_persisted_outcome_json};
use patmat_core::evidence::ReplyKind;
use patmat_core::identity::{HostKind, Incarnation};
use patmat_store::{
    AskAdmission, CommitReplyParams, NewAskParams, Store, inspect_personal_data_readonly,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const DAY_MS: i64 = 86_400_000;

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn write_exec(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, String> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, String>) {
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                let target = fs::read_link(&path)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                out.insert(rel, format!("symlink:{target}"));
            } else if ft.is_dir() {
                out.insert(rel, format!("dir:{:o}", meta.permissions().mode() & 0o777));
                walk(base, &path, out);
            } else {
                let bytes = fs::read(&path).unwrap_or_default();
                out.insert(
                    rel,
                    format!(
                        "file:{:o}:{}",
                        meta.permissions().mode() & 0o777,
                        sha256_bytes(&bytes)
                    ),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn scan_dir_for_bytes(root: &Path, needle: &[u8], hits: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            scan_dir_for_bytes(&p, needle, hits);
        } else if let Ok(bytes) = fs::read(&p) {
            if bytes.windows(needle.len()).any(|w| w == needle) {
                hits.push(p);
            }
        }
    }
}

struct RetentionSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    repo_dir: PathBuf,
    shim_path: PathBuf,
    home_dir: PathBuf,
    bin_dir: PathBuf,
    mock_state: PathBuf,
    config_dir: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
    daemon_child: Option<Child>,
}

impl RetentionSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm33-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .unwrap();
        fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let repo_dir = root.path().join("repo");
        let home_dir = root.path().join("home");
        let bin_dir = root.path().join("bin");
        let mock_state = root.path().join("mock-state");
        let config_dir = home_dir.join(".config/patmat");
        let state_dir = home_dir.join(".local/state/patmat");
        for d in [
            &repo_dir,
            &repo_dir.join("scripts"),
            &repo_dir.join("mods/patmat"),
            &repo_dir.join("docs"),
            &home_dir,
            &home_dir.join(".config/herdr-app"),
            &bin_dir,
            &mock_state,
            &config_dir,
            &state_dir,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let shim_path = repo_dir.join("scripts/patmat");
        fs::write(
            repo_dir.join("SKILL.md"),
            "---\nname: pat-mat\ndescription: test skill\n---\n",
        )
        .unwrap();
        write_exec(&shim_path, "#!/usr/bin/env bash\nVERSION=0.1.0\nexit 0\n");
        fs::write(repo_dir.join("mods/patmat/main.js"), "// patmat mod\n").unwrap();
        fs::write(
            repo_dir.join("mods/patmat/mod.json"),
            "{\"title\":\"pat&mat\",\"overlay\":{\"key\":\"patmat\"}}\n",
        )
        .unwrap();
        fs::write(
            repo_dir.join("docs/troubleshooting.md"),
            "# Troubleshooting\n",
        )
        .unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        Self {
            _root: root,
            _sock_dir: sock_dir,
            repo_dir,
            shim_path,
            home_dir,
            bin_dir,
            mock_state,
            config_dir,
            state_dir,
            socket_path,
            daemon_child: None,
        }
    }

    fn patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    fn path_env(&self) -> String {
        let mut dirs = vec![
            self.bin_dir.display().to_string(),
            self.home_dir.join(".local/bin").display().to_string(),
        ];
        if let Some(jq_dir) = Command::new("which")
            .arg("jq")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| {
                Path::new(s.trim())
                    .parent()
                    .map(|p| p.display().to_string())
            })
            .filter(|d| !dirs.contains(d))
        {
            dirs.push(jq_dir);
        }
        for d in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            if !dirs.iter().any(|x| x == d) {
                dirs.push(d.to_string());
            }
        }
        dirs.join(":")
    }

    fn install_mock_tools(&self) {
        let herdr_script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf 'herdr %s\n' "$*" >>"$state/host.log"
case "${1:-}" in
  --version) printf 'herdr 0.9.5\n' ;;
  integration)
    if [ "${2:-}" = status ]; then
      printf 'claude: current (/mock)\ncodex: current (/mock)\nantigravity-cli: current (/mock)\n'
    fi
    exit 0
    ;;
  server) exit 0 ;;
esac
"#;
        write_exec(&self.bin_dir.join("herdr"), herdr_script);
        for cli in ["claude", "codex", "agy"] {
            write_exec(
                &self.bin_dir.join(cli),
                &format!(
                    "#!/usr/bin/env bash\nif [ \"${{1:-}}\" = --version ]; then echo \"{cli} 1.0.0\"; fi\nexit 0\n"
                ),
            );
        }
    }

    fn install_mock_hc_immediate_exit(&self, canary: &str) {
        let hc_script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
case "${{1:-}}" in
  --version) echo "hc 0.1.23" ;;
  status)
    printf '{{"running":true,"socket":"/tmp/mock-hc.sock"}}\n'
    ;;
  list)
    printf '[{{"id":"t1","title":"lead","cwd":"/tmp","status":"idle","pid":12345,"meta":{{"patmat_name":"lead","patmat_role":"coord","patmat_doing":"ready","patmat_kind":"claude"}}}}]\n'
    ;;
  get)
    if [ "${{2:-}}" = "t1" ]; then
      printf '{{"id":"t1","title":"lead","cwd":"/tmp","status":"idle","pid":12345,"meta":{{"patmat_name":"lead","patmat_role":"coord","patmat_doing":"ready","patmat_kind":"claude"}}}}\n'
    else
      printf 'terminal not found\n' >&2
      exit 1
    fi
    ;;
  spawn)
    printf 'fatal: secret screen leak {canary}\n' >&2
    exit 1
    ;;
  read)
    touch "$state/hc_read_called"
    printf 'dialog prompt secret {canary}\n'
    ;;
  *)
    exit 0
    ;;
esac
"#
        );
        write_exec(&self.bin_dir.join("hc"), &hc_script);
    }

    fn cmd(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Command {
        let mut cmd = Command::new(self.patmat_bin());
        cmd.args(args)
            .env_clear()
            .env("HOME", &self.home_dir)
            .env("PATH", self.path_env())
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_SHIM_PATH", &self.shim_path)
            .env("PATMAT_CONFIG_DIR", &self.config_dir)
            .env("PATMAT_STATE_DIR", &self.state_dir)
            .env("PATMAT_INSTALL_STATE_DIR", &self.state_dir)
            .env("PATMAT_SOCKET", &self.socket_path)
            .env("MOCK_STATE", &self.mock_state)
            .stdin(Stdio::null());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd
    }

    fn run(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        self.cmd(args, extra_env).output().unwrap()
    }

    fn start_daemon(&mut self) {
        let child = self
            .cmd(&["daemon", "run"], &[])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn patmat-rs daemon run");
        self.daemon_child = Some(child);
        for _ in 0..80 {
            let st = self.run(&["daemon", "status", "--json"], &[]);
            if st.status.success() {
                return;
            }
            if let Some(child) = self.daemon_child.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    let out = self
                        .daemon_child
                        .take()
                        .unwrap()
                        .wait_with_output()
                        .unwrap();
                    panic!(
                        "daemon exited early ({status:?}): stderr={}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("daemon did not become ready in time");
    }

    fn stop_daemon(&mut self) {
        let _ = self.run(&["daemon", "stop"], &[]);
        if let Some(mut child) = self.daemon_child.take() {
            for _ in 0..60 {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for RetentionSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

#[test]
fn daemon_startup_cleanup_honors_config_retention_preserves_long_term_cards_and_falls_back_on_invalid_config()
 {
    let mut sb = RetentionSandbox::new();
    let now = now_epoch_ms();
    let t_notice = now - 3 * DAY_MS;
    let t_answered = now - 4 * DAY_MS;
    let t_open = now - 5 * DAY_MS;
    let t_ended = now - 4 * DAY_MS;
    let t_ancient = now - 400 * DAY_MS;

    let open_ask_id: String;
    let answered_ask_id: String;
    let ended_instance_id: String;
    {
        let mut store = Store::open(&sb.state_dir, t_open).unwrap();
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "dev",
                "/tmp/dev.sock",
                "gen-33",
                t_open,
                || [0x31; 16],
            )
            .unwrap();
        let p_inc = Incarnation {
            kind: "host_session".into(),
            value: "p1-33".into(),
            source: "herdr".into(),
        };
        let parent = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &p_inc,
                Some("lead"),
                t_open,
                || [0x32; 16],
            )
            .unwrap();
        let c_inc = Incarnation {
            kind: "host_session".into(),
            value: "c1-33".into(),
            source: "herdr".into(),
        };
        let child = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &c_inc,
                Some("worker"),
                t_open,
                || [0x33; 16],
            )
            .unwrap();
        let e_inc = Incarnation {
            kind: "host_session".into(),
            value: "ended-33".into(),
            source: "herdr".into(),
        };
        let ended = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p9",
                "codex",
                &e_inc,
                Some("old"),
                t_ended,
                || [0x34; 16],
            )
            .unwrap();
        ended_instance_id = ended.instance_id.clone();

        // Notice 3 days ago -> expires when notice_days = 2.
        let _ = store
            .admit_notice(
                "op_33000000000000000000000000000001",
                &parent.instance_id,
                b"notice",
                &parent.instance_id,
                &child.instance_id,
                "lead",
                t_notice,
                || Ok([0x41; 16]),
            )
            .unwrap();

        // Open ask 5 days ago -> survives when open_ask_days = 10.
        open_ask_id = match store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_33000000000000000000000000000002",
                    principal_id: &parent.instance_id,
                    canonical_args: b"open",
                    from_type: "agent",
                    from_id: &parent.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &child.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "worker@w1:p2",
                    subject: "still open",
                    subject_source: SubjectSource::Explicit,
                    body: "keep me",
                    id_prefix: "lead",
                    now_ms: t_open,
                },
                || Ok([0x42; 16]),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted open ask"),
        };

        // Answered ask 4 days ago -> expires when answered_ask_days = 3.
        answered_ask_id = match store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_33000000000000000000000000000003",
                    principal_id: &parent.instance_id,
                    canonical_args: b"ans",
                    from_type: "agent",
                    from_id: &parent.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &child.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "worker@w1:p2",
                    subject: "already answered",
                    subject_source: SubjectSource::Explicit,
                    body: "prune me",
                    id_prefix: "lead",
                    now_ms: t_answered,
                },
                || Ok([0x43; 16]),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted answered ask"),
        };
        store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_33000000000000000000000000000004",
                ask_id: &answered_ask_id,
                canonical_args: b"reply",
                caller_inst: &child,
                caller_by_address: "worker@w1:p2",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "done",
                now_ms: t_answered + 1_000,
            })
            .unwrap();

        // Mark ended instance as ended 4 days ago (expires when ended_instance_days = 3).
        store
            .connection()
            .execute(
                &format!(
                    "UPDATE instances SET ended_at = {t_ended} WHERE instance_id = '{ended_instance_id}'"
                ),
                [],
            )
            .unwrap();

        // Seed 400-day-old long_term_card & active management pairing (MUST survive).
        store
            .connection()
            .execute(
                &format!(
                    "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, role, created_at, updated_at)
                     VALUES ('/repo/x', '/repo/x', 'codex', 'eternal-reviewer', 'reviewer', {t_ancient}, {t_ancient})"
                ),
                [],
            )
            .unwrap();
        store
            .upsert_management_client(
                "claude-desktop",
                "claude-desktop",
                "Claude Desktop",
                "claude-policy",
                &[0xee; 32],
                t_ancient,
            )
            .unwrap();
    }

    // Seed 3 recent migration backups (max_migration_backups = 1 should keep only newest).
    let backups_dir = sb.state_dir.join("backups");
    fs::create_dir_all(&backups_dir).unwrap();
    fs::set_permissions(&backups_dir, fs::Permissions::from_mode(0o700)).unwrap();
    for offset in [3000i64, 2000, 1000] {
        let ts = now - offset;
        let p = backups_dir.join(format!("state-v1-{ts}.sqlite3"));
        fs::write(&p, b"bak").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Write custom [retention] config.
    let cfg_path = sb.config_dir.join("config.toml");
    fs::write(
        &cfg_path,
        "schema_version = 1\n\n[retention]\nnotice_days = 2\ntombstone_days = 2\nended_instance_days = 3\nanswered_ask_days = 3\nopen_ask_days = 10\nmax_migration_backups = 1\n",
    )
    .unwrap();

    // Start daemon -> startup cleanup reads config.toml [retention].
    sb.start_daemon();
    sb.stop_daemon();

    let store = Store::open(&sb.state_dir, now).unwrap();
    assert!(
        store.get_ask_record(&open_ask_id).unwrap().is_some(),
        "open ask (5d < 10d) must survive"
    );
    assert!(
        store.get_ask_record(&answered_ask_id).unwrap().is_none(),
        "answered ask (4d > 3d) must be pruned"
    );
    let notice_count: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM notices", [], |r| r.get(0))
        .unwrap();
    assert_eq!(notice_count, 0, "notice (3d > 2d) must be pruned");
    let ended_count: i64 = store
        .connection()
        .query_row(
            &format!("SELECT COUNT(*) FROM instances WHERE instance_id = '{ended_instance_id}'"),
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ended_count, 0, "ended instance (4d > 3d) must be pruned");

    let ltc_name: String = store
        .connection()
        .query_row(
            "SELECT full_name FROM long_term_cards WHERE project_root = '/repo/x'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ltc_name, "eternal-reviewer");

    let active_mgmt: i64 = store
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM management_clients WHERE client_id = 'claude-desktop' AND revoked_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(active_mgmt, 1);

    let fk_violations: usize = store
        .connection()
        .prepare("PRAGMA foreign_key_check")
        .unwrap()
        .query_map([], |_| Ok(()))
        .unwrap()
        .count();
    assert_eq!(fk_violations, 0);
    drop(store);

    let remaining_backups: Vec<_> = fs::read_dir(&backups_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(remaining_backups.len(), 1);

    // Invalid config.toml MUST NOT block daemon startup or overwrite the user's file; daemon logs
    // a redacted cleanup_config warning and falls back to default retention.
    let broken_cfg = "schema_version = 1\n\n[retention]\nnotice_days = 0\n";
    fs::write(&cfg_path, broken_cfg).unwrap();
    sb.start_daemon();
    sb.stop_daemon();
    assert_eq!(
        fs::read_to_string(&cfg_path).unwrap(),
        broken_cfg,
        "invalid config.toml must remain untouched"
    );
    let daemon_log = fs::read_to_string(sb.state_dir.join("logs/daemon.log")).unwrap_or_default();
    assert!(
        daemon_log.contains("cleanup_config"),
        "expected cleanup_config fallback warning in daemon.log, got:\n{daemon_log}"
    );
}

#[test]
fn zero_screen_persistence_canary_never_touches_sqlite_wal_logs_or_backups() {
    let mut sb = RetentionSandbox::new();
    let canary = "PM_CANARY_ISSUE33_ZERO_PERSIST_7781";
    sb.install_mock_hc_immediate_exit(canary);
    sb.start_daemon();

    let mcp_log = sb.state_dir.join("logs/mcp.log");
    let hc_env = [
        ("HERDR_ENV", "0"),
        ("HC_TERMINAL_ID", "t1"),
        ("PATMAT_MCP_LOG", mcp_log.to_str().unwrap()),
    ];

    // 1. Immediate-exit `hc spawn` carrying canary on stderr & `hc read` screen -> fails without
    //    calling `hc read` and without leaking canary into stdout/stderr.
    let spawn_out = sb.run(
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "gone-33",
            "--json",
        ],
        &hc_env,
    );
    assert!(!spawn_out.status.success());
    assert!(!String::from_utf8_lossy(&spawn_out.stdout).contains(canary));
    assert!(!String::from_utf8_lossy(&spawn_out.stderr).contains(canary));
    assert!(
        !sb.mock_state.join("hc_read_called").exists(),
        "hc immediate-exit spawn must NEVER invoke `hc read`"
    );

    // 2. MCP stdio round-trip with PATMAT_MCP_LOG enabled.
    let mut mcp_child = sb
        .cmd(&["mcp"], &hc_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = mcp_child.stdin.as_mut().unwrap();
        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0.1"}
            }
        });
        let call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "spawn",
                "arguments": {"kind": "claude", "cwd": "/tmp", "full_name": "gone-mcp-33"}
            }
        });
        writeln!(stdin, "{init}").unwrap();
        writeln!(stdin, "{call}").unwrap();
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert!(!String::from_utf8_lossy(&mcp_out.stdout).contains(canary));
    assert!(!String::from_utf8_lossy(&mcp_out.stderr).contains(canary));

    // 3. Create an online SQLite backup while WAL exists so backups/ is covered too.
    let backup_dir = sb.state_dir.join("backups");
    fs::create_dir_all(&backup_dir).unwrap();
    let backup_path = backup_dir.join("state-v2-1700000000000.sqlite3");
    {
        let store = Store::open(&sb.state_dir, now_epoch_ms()).unwrap();
        let backup_sql = format!("VACUUM INTO '{}';", backup_path.display());
        store.connection().execute_batch(&backup_sql).unwrap();
    }
    assert!(backup_path.is_file());

    sb.stop_daemon();

    // 4. Scan EVERY file in state_dir (SQLite DB, -wal, -shm, daemon.log, mcp.log, backups/*)
    //    and config_dir for the canary byte sequence.
    let mut hits = Vec::new();
    scan_dir_for_bytes(&sb.state_dir, canary.as_bytes(), &mut hits);
    scan_dir_for_bytes(&sb.config_dir, canary.as_bytes(), &mut hits);
    assert!(
        hits.is_empty(),
        "sensitive screen/dialog canary MUST NEVER appear on disk: {hits:?}"
    );

    // 5. Persistence field allowlists reject screen/raw/redacted/answer keys.
    for forbidden_key in [
        "screen_content",
        "raw_output",
        "raw_lines",
        "redacted_lines",
        "redacted_text",
        "answer_text",
        "redacted_screen",
        "answer_input",
    ] {
        let payload = json!({ forbidden_key: canary }).to_string();
        assert!(
            validate_persisted_evidence_json(&payload).is_err(),
            "evidence allowlist must reject {forbidden_key}"
        );
        assert!(
            validate_persisted_outcome_json(&payload).is_err(),
            "outcome validator must reject {forbidden_key}"
        );
    }
}

#[test]
fn uninstall_preserves_personal_data_emits_left_in_place_upgrade_preserves_and_purge_data_is_safe()
{
    let sb = RetentionSandbox::new();
    sb.install_mock_tools();

    // 1. Initial install.
    let inst = sb.run(&["install", "--json"], &[]);
    assert!(
        inst.status.success(),
        "install failed: stdout={} stderr={}",
        String::from_utf8_lossy(&inst.stdout),
        String::from_utf8_lossy(&inst.stderr)
    );
    assert!(sb.home_dir.join(".local/bin/patmat").exists());

    // 2. Seed rich personal data: config.toml (custom preset + [retention]), long_term_cards,
    //    active management pairing + credential, asks/replies/notices, logs, and backup.
    let custom_cfg = "schema_version = 1\n\n[presets.my_fast]\nkind = \"codex\"\nrole = \"fast reviewer\"\n\n[retention]\nnotice_days = 14\n";
    fs::write(sb.config_dir.join("config.toml"), custom_cfg).unwrap();
    let cred_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let cred_hash = patmat_store::sha256_bytes(cred_token.as_bytes());
    let logs_dir = sb.state_dir.join("logs");
    fs::create_dir_all(&logs_dir).unwrap();
    fs::set_permissions(&logs_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(logs_dir.join("daemon.log"), "ok\n").unwrap();
    let backups_dir = sb.state_dir.join("backups");
    fs::create_dir_all(&backups_dir).unwrap();
    fs::set_permissions(&backups_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(backups_dir.join("state-v1-1000.sqlite3"), b"bak").unwrap();

    let now = now_epoch_ms();
    {
        let mut store = Store::open(&sb.state_dir, now).unwrap();
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "dev",
                "/tmp/dev.sock",
                "gen-u",
                now,
                || [0x81; 16],
            )
            .unwrap();
        let p_inc = Incarnation {
            kind: "host_session".into(),
            value: "u-p1".into(),
            source: "herdr".into(),
        };
        let parent = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &p_inc,
                Some("lead"),
                now,
                || [0x82; 16],
            )
            .unwrap();
        let c_inc = Incarnation {
            kind: "host_session".into(),
            value: "u-p2".into(),
            source: "herdr".into(),
        };
        let child = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &c_inc,
                Some("worker"),
                now,
                || [0x83; 16],
            )
            .unwrap();
        store
            .connection()
            .execute(
                &format!(
                    "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, role, created_at, updated_at)
                     VALUES ('/p1', '/p1', 'codex', 'reviewer', 'code review', {now}, {now}),
                            ('/p2', '/p2', 'claude', 'builder', 'impl', {now}, {now})"
                ),
                [],
            )
            .unwrap();
        store
            .upsert_management_client(
                "claude-desktop",
                "claude-desktop",
                "Claude Desktop",
                "claude-policy",
                &cred_hash,
                now,
            )
            .unwrap();
        let creds_dir = sb.state_dir.join("credentials");
        fs::create_dir_all(&creds_dir).unwrap();
        fs::set_permissions(&creds_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let cred_file = creds_dir.join("claude-desktop.token");
        fs::write(&cred_file, format!("{cred_token}\n")).unwrap();
        fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o600)).unwrap();
        let _ = store
            .admit_notice(
                "op_81000000000000000000000000000001",
                &parent.instance_id,
                b"n1",
                &parent.instance_id,
                &child.instance_id,
                "lead",
                now,
                || Ok([0x84; 16]),
            )
            .unwrap();
        let ask_id = match store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_81000000000000000000000000000002",
                    principal_id: &parent.instance_id,
                    canonical_args: b"a1",
                    from_type: "agent",
                    from_id: &parent.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &child.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "worker@w1:p2",
                    subject: "q",
                    subject_source: SubjectSource::Explicit,
                    body: "hello",
                    id_prefix: "lead",
                    now_ms: now,
                },
                || Ok([0x85; 16]),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted ask"),
        };
        store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_81000000000000000000000000000003",
                ask_id: &ask_id,
                canonical_args: b"r1",
                caller_inst: &child,
                caller_by_address: "worker@w1:p2",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "world",
                now_ms: now + 100,
            })
            .unwrap();
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    let _ = fs::remove_file(sb.state_dir.join("state.sqlite3-wal"));
    let _ = fs::remove_file(sb.state_dir.join("state.sqlite3-shm"));

    // 3. Upgrade (`patmat install` rerun) preserves custom presets, long_term_cards, unexpired
    //    history, and active pairings.
    let upgrade = sb.run(&["install", "--json"], &[]);
    assert!(upgrade.status.success());
    assert_eq!(
        fs::read_to_string(sb.config_dir.join("config.toml")).unwrap(),
        custom_cfg
    );
    let snap_after_upgrade = inspect_personal_data_readonly(&sb.state_dir);
    assert_eq!(snap_after_upgrade.long_term_cards.len(), 2);
    assert_eq!(snap_after_upgrade.active_management_pairings.len(), 1);
    assert_eq!(snap_after_upgrade.ask_count, 1);
    assert_eq!(snap_after_upgrade.reply_count, 1);
    assert_eq!(snap_after_upgrade.notice_count, 1);

    // 4. Default `uninstall --dry-run` (text & JSON) is strictly zero-write and lists all
    //    `Left in place:` items without creating -wal/-shm.
    let before_dry = snapshot_tree(&sb.home_dir);
    let dry_txt = sb.run(&["uninstall", "--dry-run"], &[]);
    assert!(dry_txt.status.success());
    let dry_stdout = String::from_utf8_lossy(&dry_txt.stdout);
    assert!(dry_stdout.contains("Left in place:"), "{dry_stdout}");
    assert!(dry_stdout.contains(".config/patmat"), "{dry_stdout}");
    assert!(dry_stdout.contains("reviewer"), "{dry_stdout}");
    assert!(dry_stdout.contains(".local/state/patmat"), "{dry_stdout}");
    assert!(dry_stdout.contains("claude-desktop"), "{dry_stdout}");
    assert!(
        dry_stdout.contains("patmat manage revoke claude-desktop"),
        "{dry_stdout}"
    );
    assert!(
        dry_stdout.contains("patmat uninstall --purge-data"),
        "{dry_stdout}"
    );

    let dry_json_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
    assert!(dry_json_out.status.success());
    let dry_json: Value = serde_json::from_slice(&dry_json_out.stdout).unwrap();
    assert_eq!(dry_json["ok"], true);
    assert_eq!(dry_json["data"]["purge_data"], false);
    let categories: Vec<&str> = dry_json["data"]["left_in_place"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["category"].as_str())
        .collect();
    for required in [
        "config_presets",
        "long_term_cards",
        "history_and_logs",
        "active_management_pairings",
        "repository",
    ] {
        assert!(
            categories.contains(&required),
            "missing Left in place category '{required}' in {categories:?}"
        );
    }
    assert_eq!(
        before_dry,
        snapshot_tree(&sb.home_dir),
        "uninstall --dry-run MUST be strictly zero-write"
    );

    // 5. Default `uninstall` removes installer-owned shim, deletes ZERO personal data, and prints
    //    `Left in place:`.
    let uninst_out = sb.run(&["uninstall", "--json"], &[]);
    assert!(uninst_out.status.success());
    let uninst_json: Value = serde_json::from_slice(&uninst_out.stdout).unwrap();
    assert_eq!(uninst_json["ok"], true);
    assert_eq!(uninst_json["data"]["purge_data"], false);
    assert!(
        uninst_json["data"]["purged_paths"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        !sb.home_dir.join(".local/bin/patmat").exists(),
        "installer-owned shim must be removed"
    );
    assert_eq!(
        fs::read_to_string(sb.config_dir.join("config.toml")).unwrap(),
        custom_cfg,
        "default uninstall must NEVER delete config.toml"
    );
    assert!(sb.state_dir.join("state.sqlite3").is_file());
    assert!(
        sb.state_dir
            .join("credentials/claude-desktop.token")
            .is_file()
    );
    assert!(sb.state_dir.join("logs/daemon.log").is_file());
    assert!(sb.state_dir.join("backups/state-v1-1000.sqlite3").is_file());
    let snap_after_uninst = inspect_personal_data_readonly(&sb.state_dir);
    assert_eq!(snap_after_uninst.long_term_cards.len(), 2);
    assert_eq!(snap_after_uninst.active_management_pairings.len(), 1);

    // 6. `install --purge-data` is rejected with exit 2 (`usage`).
    let bad_install = sb.run(&["install", "--purge-data", "--json"], &[]);
    assert_eq!(bad_install.status.code(), Some(2));

    // 7. Re-install, then test `uninstall --purge-data --dry-run` (strictly zero-write).
    assert!(sb.run(&["install", "--json"], &[]).status.success());
    let before_purge_dry = snapshot_tree(&sb.home_dir);
    let purge_dry = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
    assert!(purge_dry.status.success());
    let purge_dry_json: Value = serde_json::from_slice(&purge_dry.stdout).unwrap();
    assert_eq!(purge_dry_json["data"]["purge_data"], true);
    let has_purge_item = purge_dry_json["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["action"] == "purge");
    assert!(has_purge_item, "expected purge item in preview");
    assert_eq!(
        before_purge_dry,
        snapshot_tree(&sb.home_dir),
        "uninstall --purge-data --dry-run MUST be strictly zero-write"
    );

    // 8. Live-daemon fail-closed guard: exclusive flock on daemon.lock blocks `--purge-data`
    //    BEFORE deleting any installer or personal files AND writes ZERO files (no recovery-manifest.json).
    let lock_path = sb.state_dir.join("daemon.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0, "failed to acquire test flock on daemon.lock");

    let before_blocked_purge = snapshot_tree(&sb.home_dir);
    let blocked_purge = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
    assert!(!blocked_purge.status.success());
    let blocked_json: Value = serde_json::from_slice(&blocked_purge.stdout).unwrap();
    assert_eq!(blocked_json["error"]["code"], "install_failed");
    assert!(
        blocked_json["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("patmat daemon stop"),
        "expected daemon-stop guidance, got: {blocked_json}"
    );
    assert!(
        !sb.state_dir.join("recovery-manifest.json").exists(),
        "pre-flight rejection must NEVER write recovery-manifest.json"
    );
    assert_eq!(
        before_blocked_purge,
        snapshot_tree(&sb.home_dir),
        "live-daemon pre-flight rejection MUST leave filesystem 100% untouched"
    );

    // Release flock; verify chmod 000 daemon.lock and symlink daemon.lock BOTH fail closed with
    // zero deletions and zero recovery-manifest.json written.
    drop(lock_file);

    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o000)).unwrap();
    let before_chmod000 = snapshot_tree(&sb.home_dir);
    let chmod000_purge = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
    let after_chmod000 = snapshot_tree(&sb.home_dir);
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        !chmod000_purge.status.success(),
        "unreadable chmod 000 daemon.lock MUST fail closed"
    );
    let chmod000_json: Value = serde_json::from_slice(&chmod000_purge.stdout).unwrap();
    assert_eq!(chmod000_json["error"]["code"], "install_failed");
    assert_eq!(
        chmod000_json["data"]["recovery_manifest"]["failed_step"],
        "personal:daemon_lock"
    );
    assert_eq!(
        before_chmod000, after_chmod000,
        "chmod 000 daemon.lock rejection MUST leave filesystem 100% untouched"
    );

    fs::remove_file(&lock_path).unwrap();
    let fake_lock_target = sb._root.path().join("fake-lock-target");
    fs::write(&fake_lock_target, b"lock").unwrap();
    symlink(&fake_lock_target, &lock_path).unwrap();
    let before_symlock = snapshot_tree(&sb.home_dir);
    let symlock_purge = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
    assert!(
        !symlock_purge.status.success(),
        "symlink daemon.lock MUST fail closed"
    );
    let symlock_json: Value = serde_json::from_slice(&symlock_purge.stdout).unwrap();
    assert_eq!(symlock_json["error"]["code"], "install_failed");
    assert_eq!(
        symlock_json["data"]["recovery_manifest"]["failed_step"],
        "personal:daemon_lock"
    );
    assert_eq!(
        before_symlock,
        snapshot_tree(&sb.home_dir),
        "symlink daemon.lock rejection MUST leave filesystem 100% untouched"
    );
    fs::remove_file(&lock_path).unwrap();

    // Now run real `uninstall --purge-data`.
    let purged = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
    assert!(
        purged.status.success(),
        "purge-data failed: stdout={} stderr={}",
        String::from_utf8_lossy(&purged.stdout),
        String::from_utf8_lossy(&purged.stderr)
    );
    let purged_json: Value = serde_json::from_slice(&purged.stdout).unwrap();
    assert_eq!(purged_json["ok"], true);
    assert_eq!(purged_json["data"]["purge_data"], true);
    assert!(
        !purged_json["data"]["purged_paths"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(!sb.home_dir.join(".local/bin/patmat").exists());
    assert!(!sb.config_dir.exists(), "config dir must be purged");
    assert!(
        !sb.state_dir.exists(),
        "state dir must be purged (including no recreated manifest)"
    );

    // 9. Symlink safety: if config_dir is a symlink to external dotfiles, `--purge-data` unlinks
    //    ONLY the symlink and preserves external dotfiles target untouched!
    let external_dotfiles = sb._root.path().join("external-dotfiles-patmat");
    fs::create_dir_all(&external_dotfiles).unwrap();
    fs::write(external_dotfiles.join("config.toml"), custom_cfg).unwrap();
    symlink(&external_dotfiles, &sb.config_dir).unwrap();
    let sym_purge = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
    assert!(sym_purge.status.success());
    assert!(
        fs::symlink_metadata(&sb.config_dir).is_err(),
        "symlink itself must be unlinked"
    );
    assert_eq!(
        fs::read_to_string(external_dotfiles.join("config.toml")).unwrap(),
        custom_cfg,
        "external dotfiles target MUST NEVER be deleted when following symlinks"
    );

    // 10. Real-HOME isolation under PATMAT_TEST_MODE=1: pointing PATMAT_CONFIG_DIR,
    //     PATMAT_INSTALL_STATE_DIR, OR default real HOME at the real user's ~/.config/patmat or
    //     ~/.local/state/patmat MUST fail closed with zero disk mutations.
    let real_home = std::env::var("HOME").unwrap_or_default();
    if !real_home.is_empty() {
        let real_cfg = PathBuf::from(&real_home).join(".config/patmat");
        let guard_out = sb.run(
            &["uninstall", "--purge-data", "--json"],
            &[("PATMAT_CONFIG_DIR", real_cfg.to_str().unwrap())],
        );
        assert!(
            !guard_out.status.success(),
            "PATMAT_TEST_MODE=1 MUST refuse real user ~/.config/patmat"
        );
        let guard_json: Value = serde_json::from_slice(&guard_out.stdout).unwrap();
        assert_eq!(guard_json["error"]["code"], "invalid_argument");
        assert!(
            guard_json["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("PATMAT_TEST_MODE=1"),
            "expected PATMAT_TEST_MODE=1 refusal reason, got: {guard_json}"
        );

        let real_state = PathBuf::from(&real_home).join(".local/state/patmat");
        let guard_inst_state = sb.run(
            &["uninstall", "--purge-data", "--json"],
            &[("PATMAT_INSTALL_STATE_DIR", real_state.to_str().unwrap())],
        );
        assert!(
            !guard_inst_state.status.success(),
            "PATMAT_TEST_MODE=1 MUST refuse real user PATMAT_INSTALL_STATE_DIR"
        );
        let guard_inst_json: Value = serde_json::from_slice(&guard_inst_state.stdout).unwrap();
        assert_eq!(guard_inst_json["error"]["code"], "invalid_argument");

        // Unset explicit PATMAT_*_DIR overrides with HOME=<real_home>: default HOME-derived paths
        // MUST ALSO fail closed immediately before any reads/writes.
        let guard_real_home = Command::new(sb.patmat_bin())
            .args(["uninstall", "--purge-data", "--json"])
            .env_clear()
            .env("HOME", &real_home)
            .env("PATH", sb.path_env())
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_SHIM_PATH", &sb.shim_path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            !guard_real_home.status.success(),
            "PATMAT_TEST_MODE=1 with default real HOME MUST fail closed"
        );
        let guard_rh_json: Value = serde_json::from_slice(&guard_real_home.stdout).unwrap();
        assert_eq!(guard_rh_json["error"]["code"], "invalid_argument");
    }
}

#[test]
fn uninstall_dry_run_preserves_uncheckpointed_wal_shm_and_strips_token_suffix_in_cred_fallback() {
    // Part A: Uncheckpointed WAL + SHM MUST have zero byte and zero mtime changes under
    // `patmat uninstall --dry-run --json`.
    let sb = RetentionSandbox::new();
    sb.install_mock_tools();
    let now = now_epoch_ms();
    let store = Store::open(&sb.state_dir, now).unwrap();
    store
        .connection()
        .execute(
            &format!(
                "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, role, created_at, updated_at)
                 VALUES ('/p1', '/p1', 'codex', 'keeper', 'dev', {now}, {now})"
            ),
            [],
        )
        .unwrap();
    store
        .connection()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
        .unwrap();
    store
        .connection()
        .execute(
            &format!(
                "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, role, created_at, updated_at)
                 VALUES ('/p2', '/p2', 'claude', 'unflushed', 'dev', {now}, {now})"
            ),
            [],
        )
        .unwrap();

    let db_path = sb.state_dir.join("state.sqlite3");
    let wal_path = sb.state_dir.join("state.sqlite3-wal");
    let shm_path = sb.state_dir.join("state.sqlite3-shm");
    assert!(fs::metadata(&wal_path).unwrap().len() > 0);
    assert!(shm_path.is_file());

    let stat_file = |p: &Path| {
        let meta = fs::symlink_metadata(p).unwrap();
        (
            sha256_bytes(&fs::read(p).unwrap()),
            meta.mtime(),
            meta.mtime_nsec(),
        )
    };
    let before = (
        stat_file(&db_path),
        stat_file(&wal_path),
        stat_file(&shm_path),
    );
    let dry = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
    assert!(dry.status.success());
    let after = (
        stat_file(&db_path),
        stat_file(&wal_path),
        stat_file(&shm_path),
    );
    assert_eq!(before.0, after.0, "state.sqlite3 must not mutate");
    assert_eq!(before.1, after.1, "state.sqlite3-wal must not mutate");
    assert_eq!(
        before.2, after.2,
        "state.sqlite3-shm bytes and mtime MUST NOT mutate under uninstall --dry-run"
    );
    drop(store);

    // Part B: Missing DB and corrupt DB credential fallback MUST strip `.token` (and `.cred`/`.key`),
    // ignore `.tmp`/`.prev`/dotfiles, and emit valid `patmat manage revoke claude-desktop`.
    for corrupt_db in [false, true] {
        let sb_cred = RetentionSandbox::new();
        sb_cred.install_mock_tools();
        if corrupt_db {
            fs::write(sb_cred.state_dir.join("state.sqlite3"), b"corrupt-db").unwrap();
        }
        let creds_dir = sb_cred.state_dir.join("credentials");
        fs::create_dir_all(&creds_dir).unwrap();
        fs::set_permissions(&creds_dir, fs::Permissions::from_mode(0o700)).unwrap();
        for fname in [
            "claude-desktop.token",
            "codex-desktop.cred",
            "claude-desktop.token.tmp",
            "claude-desktop.token.prev",
            ".hidden.token",
        ] {
            let p = creds_dir.join(fname);
            fs::write(&p, b"secret-placeholder\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let out = sb_cred.run(&["uninstall", "--dry-run", "--json"], &[]);
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        if corrupt_db {
            // FIX-05: a corrupt `state.sqlite3` yields an incomplete active-work inventory, so
            // default `uninstall --dry-run` pauses fail-closed (exit 1) while still reporting
            // `active_management_pairings` credential fallback items; `--continue-with-active-work`
            // acknowledges the incomplete inventory and exits 0 with identical `left_in_place`.
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(doc["ok"], false);
            assert!(
                doc["data"]["incomplete_checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|ic| ic["check"] == "active_work_inventory"),
                "corrupt DB dry-run must report incomplete active_work_inventory: {doc}"
            );
            let cont = sb_cred.run(
                &[
                    "uninstall",
                    "--dry-run",
                    "--continue-with-active-work",
                    "--json",
                ],
                &[],
            );
            assert!(cont.status.success());
            let cont_doc: Value = serde_json::from_slice(&cont.stdout).unwrap();
            assert_eq!(
                cont_doc["data"]["left_in_place"], doc["data"]["left_in_place"],
                "corrupt DB dry-run left_in_place must match under --continue-with-active-work"
            );
        } else {
            assert!(out.status.success());
        }
        let pairing = doc["data"]["left_in_place"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["category"] == "active_management_pairings")
            .expect("missing active_management_pairings entry");
        let items: Vec<&str> = pairing["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            items,
            vec![
                "claude-desktop (credential file present)",
                "codex-desktop (credential file present)",
            ],
            "corrupt_db={corrupt_db}: unexpected credential fallback items: {items:?}"
        );
        let next_step = pairing["next_step"].as_str().unwrap_or_default();
        assert!(
            next_step.contains("patmat manage revoke claude-desktop")
                && !next_step.contains("claude-desktop.token"),
            "corrupt_db={corrupt_db}: invalid revoke hint: {next_step}"
        );
    }
}

#[test]
fn subcommand_help_double_dash_and_doctor_on_demand_troubleshooting_reference() {
    let sb = RetentionSandbox::new();
    sb.install_mock_tools();

    // Every subcommand supports --help and -h with exit 0, zero daemon wake, zero stdin hang,
    // and zero Touch ID prompts.
    let help_cases: &[(&[&str], &[&str])] = &[
        (&["--help"], &["usage:", "patmat", "--help"]),
        (&["-h"], &["usage:", "patmat"]),
        (&["help"], &["usage:", "patmat"]),
        (&["me", "--help"], &["patmat me", "--json"]),
        (&["me", "-h"], &["patmat me"]),
        (&["who", "--help"], &["patmat who", "--peers", "--"]),
        (&["find", "--help"], &["patmat find", "--"]),
        (&["card", "--help"], &["patmat card", "--name", "--forget"]),
        (
            &["ask", "--help"],
            &["patmat ask", "Stdin body", "<<'EOF'", "--wait", "--"],
        ),
        (
            &["reply", "--help"],
            &["patmat reply", "Stdin body", "<<'EOF'", "--refuse"],
        ),
        (
            &["result", "--help"],
            &["patmat result", "--body-only", "--wait"],
        ),
        (
            &["tell", "--help"],
            &["patmat tell", "Stdin body", "<<'EOF'", "--"],
        ),
        (
            &["spawn", "--help"],
            &["patmat spawn", "--preset", "--", "dsh"],
        ),
        (&["dismiss", "--help"], &["patmat dismiss", "--force", "--"]),
        (&["presets", "--help"], &["patmat presets", "--validate"]),
        (&["doctor", "--help"], &["patmat doctor", "--no-start"]),
        (
            &["selftest", "--help"],
            &["patmat selftest", "--confirm-paid"],
        ),
        (&["install", "--help"], &["patmat install", "--dry-run"]),
        (
            &["uninstall", "--help"],
            &["patmat uninstall", "--purge-data", "Left in place:"],
        ),
        (&["mcp", "--help"], &["patmat mcp", "--manage"]),
        (&["version", "--help"], &["patmat version"]),
        (&["daemon", "--help"], &["patmat daemon", "status", "stop"]),
        (&["daemon", "run", "--help"], &["patmat daemon run"]),
        (&["daemon", "status", "--help"], &["patmat daemon status"]),
        (&["daemon", "stop", "--help"], &["patmat daemon stop"]),
        (&["daemon", "restart", "--help"], &["patmat daemon restart"]),
        (&["manage", "--help"], &["patmat manage", "pair", "revoke"]),
        (&["manage", "who", "--help"], &["patmat manage who"]),
        (
            &["manage", "ask", "--help"],
            &["patmat manage ask", "stdin", "<<'EOF'"],
        ),
        (&["manage", "result", "--help"], &["patmat manage result"]),
        (
            &["manage", "pair", "--help"],
            &["patmat manage pair", "--app"],
        ),
        (
            &["manage", "connections", "--help"],
            &["patmat manage connections"],
        ),
        (&["manage", "revoke", "--help"], &["patmat manage revoke"]),
    ];

    for (args, expected_snippets) in help_cases {
        let out = sb.run(args, &[]);
        assert!(
            out.status.success(),
            "help failed for {args:?}: code={:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for snippet in *expected_snippets {
            assert!(
                stdout.contains(snippet),
                "help output for {args:?} missing '{snippet}':\n{stdout}"
            );
        }
    }

    assert!(
        !sb.socket_path.exists(),
        "running --help/-h across all subcommands MUST NEVER wake the daemon"
    );

    // `--` separator boundaries:
    // 1) `who -- --help` treats `--help` as positional (fails outside host with exit 3 instead of
    //    printing help and exiting 0).
    let who_dd = sb.run(&["who", "--", "--help"], &[]);
    assert_eq!(who_dd.status.code(), Some(3));

    // 2) `uninstall -- --purge-data` rejects `--purge-data` as unexpected positional (exit 2).
    let uninst_dd = sb.run(&["uninstall", "--", "--purge-data"], &[]);
    assert_eq!(uninst_dd.status.code(), Some(2));

    // 3) `install -- --dry-run` rejects `--dry-run` as unexpected positional (exit 2).
    let inst_dd = sb.run(&["install", "--", "--dry-run"], &[]);
    assert_eq!(inst_dd.status.code(), Some(2));

    // `patmat doctor --no-start` emits on-demand `Troubleshooting reference:` pointing to the
    // existing `docs/troubleshooting.md` when failures/warnings are present.
    let doc_txt = sb.run(&["doctor", "--no-start"], &[]);
    let doc_stdout = String::from_utf8_lossy(&doc_txt.stdout);
    let expected_doc = sb.repo_dir.join("docs/troubleshooting.md");
    assert!(
        doc_stdout.contains(&format!(
            "Troubleshooting reference: {}",
            expected_doc.display()
        )),
        "expected on-demand troubleshooting reference in doctor text:\n{doc_stdout}"
    );

    let doc_json_out = sb.run(&["doctor", "--no-start", "--json"], &[]);
    let doc_json: Value = serde_json::from_slice(&doc_json_out.stdout).unwrap();
    let doc_field = doc_json["data"]["troubleshooting_doc"]
        .as_str()
        .expect("doctor JSON must populate data.troubleshooting_doc when warnings/failures exist");
    assert_eq!(Path::new(doc_field), expected_doc.as_path());
    assert!(Path::new(doc_field).is_file());
}

#[test]
fn spec_w2_wal_incomplete_snapshot_scans_credentials_honestly_without_false_zero_or_writes() {
    use std::os::unix::fs::MetadataExt;

    let sb = RetentionSandbox::new();
    sb.install_mock_tools();
    let now = now_epoch_ms();
    let store = Store::open(&sb.state_dir, now).unwrap();

    // Checkpoint an empty main DB first, then disable autocheckpoint so new writes stay in -wal.
    store
        .connection()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
        .unwrap();

    // Insert WAL-only pairing + WAL-only long-term card (NOT checkpointed into main DB pages!).
    store
        .connection()
        .execute(
            "INSERT INTO management_clients (client_id, client_type, display_name, origin_requirement, credential_hash, paired_at)
             VALUES ('wal-desktop', 'claude_desktop', 'Claude Desktop', 'local', X'0102', ?1)",
            [now],
        )
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, role, created_at, updated_at)
             VALUES ('/p1', '/p1', 'codex', 'wal-card', 'dev', ?1, ?1)",
            [now],
        )
        .unwrap();

    // Populate credentials/ with valid candidate + invalid entries that MUST be ignored.
    let creds_dir = sb.state_dir.join("credentials");
    fs::create_dir_all(&creds_dir).unwrap();
    fs::set_permissions(&creds_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let write_cred = |name: &str| {
        let p = creds_dir.join(name);
        fs::write(&p, b"secret-token-never-read\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    };
    write_cred("wal-desktop.token");
    write_cred("wal-desktop.token.tmp");
    write_cred("wal-desktop.token.prev");
    write_cred(".hidden.token");
    write_cred("notes.txt");
    fs::create_dir_all(creds_dir.join("subdir.token")).unwrap();
    let ext_file = sb._root.path().join("external.token");
    fs::write(&ext_file, b"symlinked-ignore\n").unwrap();
    symlink(&ext_file, creds_dir.join("symlinked.token")).unwrap();

    let db_path = sb.state_dir.join("state.sqlite3");
    let wal_path = sb.state_dir.join("state.sqlite3-wal");
    let shm_path = sb.state_dir.join("state.sqlite3-shm");
    assert!(fs::metadata(&wal_path).unwrap().len() > 0);
    let stat_file = |p: &Path| {
        let m = fs::symlink_metadata(p).unwrap();
        (
            sha256_bytes(&fs::read(p).unwrap()),
            m.mtime(),
            m.mtime_nsec(),
        )
    };
    let before = (
        stat_file(&db_path),
        stat_file(&wal_path),
        stat_file(&shm_path),
    );

    // 1. uninstall --dry-run (JSON & text) MUST surface wal-desktop candidate, report
    //    completeness="main_database_only", NEVER emit count=0 or "no active pairings found",
    //    and leave DB/WAL/SHM 100% untouched.
    let dry_json_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
    assert!(dry_json_out.status.success());
    let doc: Value = serde_json::from_slice(&dry_json_out.stdout).unwrap();
    let left = doc["data"]["left_in_place"].as_array().unwrap();

    let cards = left
        .iter()
        .find(|e| e["category"] == "long_term_cards")
        .expect("missing long_term_cards entry");
    assert_eq!(cards["completeness"], "main_database_only");
    assert!(
        cards.get("count").is_none() || cards["count"].is_null(),
        "incomplete long_term_cards must NOT emit definitive count: {cards}"
    );
    assert!(
        !cards["summary"].as_str().unwrap().contains("0 saved"),
        "incomplete long_term_cards must not claim definitive 0: {cards}"
    );

    let pairings = left
        .iter()
        .find(|e| e["category"] == "active_management_pairings")
        .expect("missing active_management_pairings entry");
    assert_eq!(pairings["completeness"], "main_database_only");
    assert_eq!(pairings["present"], true);
    assert!(
        pairings.get("count").is_none() || pairings["count"].is_null(),
        "incomplete pairings must NOT emit definitive count: {pairings}"
    );
    let p_items: Vec<&str> = pairings["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        p_items,
        vec!["wal-desktop (credential file present)"],
        "must include valid credential candidate and ignore .txt/dir/symlink/.tmp/.prev/.hidden"
    );

    let dry_txt_out = sb.run(&["uninstall", "--dry-run"], &[]);
    assert!(dry_txt_out.status.success());
    let dry_txt = String::from_utf8_lossy(&dry_txt_out.stdout);
    assert!(
        !dry_txt.contains("no active pairings found"),
        "WAL-incomplete text preview must NEVER falsely report 'no active pairings found':\n{dry_txt}"
    );
    assert!(dry_txt.contains("wal-desktop (credential file present)"));

    // 2. --purge-data --dry-run with WAL-only candidate must not label it as confirmed active.
    let purge_dry = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
    assert!(purge_dry.status.success());
    let purge_doc: Value = serde_json::from_slice(&purge_dry.stdout).unwrap();
    let state_item = purge_doc["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "personal:state")
        .expect("purge --dry-run must include personal:state item");
    let state_summary = state_item["summary"].as_str().unwrap();
    assert!(
        state_summary.contains("unverified management pairing candidate")
            && state_summary.contains("WAL uncheckpointed"),
        "purge summary must honestly mark WAL-only candidate unverified: {state_summary}"
    );
    let purge_left_pairings = purge_doc["data"]["left_in_place"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["category"] == "desktop_app_configs")
        .expect("purge --dry-run left_in_place must still surface unverified pairings");
    assert_eq!(purge_left_pairings["completeness"], "main_database_only");
    assert!(
        purge_left_pairings.get("count").is_none() || purge_left_pairings["count"].is_null(),
        "purge left_in_place must not emit definitive count when WAL uncheckpointed: {purge_left_pairings}"
    );

    // Strictly zero writes across all dry-run inspections!
    let after = (
        stat_file(&db_path),
        stat_file(&wal_path),
        stat_file(&shm_path),
    );
    assert_eq!(before.0, after.0);
    assert_eq!(before.1, after.1);
    assert_eq!(before.2, after.2);

    // 3. Checkpoint 1 pairing (`main-desktop`) + 1 card into main DB, then add a 2nd WAL-only
    //    pairing (`wal-second`) AND deduplicate `main-desktop.token` in credentials/.
    store
        .connection()
        .execute(
            "INSERT INTO management_clients (client_id, client_type, display_name, origin_requirement, credential_hash, paired_at)
             VALUES ('main-desktop', 'claude_desktop', 'Main App', 'local', X'0304', ?1)",
            [now],
        )
        .unwrap();
    store
        .connection()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
        .unwrap();
    // Now add a WAL-only revocation of `wal-desktop` and a new WAL-only pairing `wal-second`.
    store
        .connection()
        .execute(
            "UPDATE management_clients SET revoked_at = ?1 WHERE client_id = 'wal-desktop'",
            [now + 10],
        )
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO management_clients (client_id, client_type, display_name, origin_requirement, credential_hash, paired_at)
             VALUES ('wal-second', 'codex_desktop', 'Second App', 'local', X'0506', ?1)",
            [now + 20],
        )
        .unwrap();
    write_cred("main-desktop.token");
    write_cred("wal-second.cred");

    let dedup_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
    assert!(dedup_out.status.success());
    let dedup_doc: Value = serde_json::from_slice(&dedup_out.stdout).unwrap();
    let dedup_pairings = dedup_doc["data"]["left_in_place"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["category"] == "active_management_pairings")
        .unwrap();
    assert_eq!(dedup_pairings["completeness"], "main_database_only");
    assert!(
        dedup_pairings.get("count").is_none() || dedup_pairings["count"].is_null(),
        "must not emit definitive count while WAL-only revocation/addition is uncheckpointed"
    );
    let dedup_items: Vec<&str> = dedup_pairings["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    // main-desktop appears ONCE (confirmed in main DB, deduplicated against main-desktop.token).
    assert_eq!(
        dedup_items
            .iter()
            .filter(|s| s.starts_with("main-desktop"))
            .count(),
        1,
        "main-desktop must be deduplicated between main DB and credentials/: {dedup_items:?}"
    );
    assert!(
        dedup_items.contains(&"wal-second (credential file present)"),
        "WAL-only credential candidate must still be surfaced: {dedup_items:?}"
    );

    drop(store);
}

#[test]
fn uninstall_dry_run_and_apply_consistency_matrix_across_db_wal_cred_and_symlink_states() {
    let find_left = |doc: &Value, category: &str| -> Option<Value> {
        doc["data"]["left_in_place"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["category"] == category)
            .cloned()
    };
    let assert_no_count = |entry: &Value, ctx: &str| {
        assert!(
            entry.get("count").is_none() || entry["count"].is_null(),
            "{ctx}: expected count omitted/null, got {entry}"
        );
    };
    let stat_file = |p: &Path| {
        let m = fs::symlink_metadata(p).unwrap();
        (
            sha256_bytes(&fs::read(p).unwrap()),
            m.mtime(),
            m.mtime_nsec(),
        )
    };
    let now = now_epoch_ms();

    // 1. Clean empty environment (no state.sqlite3, no -wal, no credentials/):
    //    default uninstall dry-run & apply report Complete + count=0;
    //    --purge-data dry-run & apply omit desktop_app_configs (no false alarm) and match identically.
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        fs::remove_dir_all(&sb.state_dir).unwrap();
        fs::remove_dir_all(&sb.config_dir).unwrap();

        let before = snapshot_tree(&sb.home_dir);
        let dry_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert!(dry_out.status.success());
        let dry_doc: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        let dry_pairings = find_left(&dry_doc, "active_management_pairings").unwrap();
        assert_eq!(dry_pairings["completeness"], "complete");
        assert_eq!(dry_pairings["count"], 0);
        assert_eq!(dry_pairings["present"], false);
        assert_eq!(dry_pairings["summary"], "no active pairings found");
        let dry_cards = find_left(&dry_doc, "long_term_cards").unwrap();
        assert_eq!(dry_cards["completeness"], "complete");
        assert_eq!(dry_cards["count"], 0);
        assert_eq!(before, snapshot_tree(&sb.home_dir));

        let apply_out = sb.run(&["uninstall", "--json"], &[]);
        assert!(apply_out.status.success());
        let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
        assert_eq!(
            find_left(&apply_doc, "active_management_pairings").unwrap(),
            dry_pairings
        );

        let purge_dry_out = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        assert!(
            find_left(&purge_dry_doc, "desktop_app_configs").is_none(),
            "clean empty environment must not emit desktop_app_configs false alarm: {purge_dry_doc}"
        );
        assert_eq!(before, snapshot_tree(&sb.home_dir));

        let purge_apply_out = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"],
            purge_dry_doc["data"]["left_in_place"]
        );
    }

    // 2. Corrupt DB (zero byte/mtime mutation; FIX-05 fails closed by default on incomplete
    //    inventory, and succeeds with identical Unavailable left_in_place under
    //    --continue-with-active-work across both default & --purge-data dry-run/apply).
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        let db_path = sb.state_dir.join("state.sqlite3");
        fs::write(&db_path, b"corrupt-not-sqlite").unwrap();
        let before_db = stat_file(&db_path);

        let default_dry = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert_eq!(default_dry.status.code(), Some(1));
        let default_dry_doc: Value = serde_json::from_slice(&default_dry.stdout).unwrap();
        assert_eq!(
            default_dry_doc["data"]["uninstall_impact"]["pause_enforced"],
            true
        );
        assert!(
            default_dry_doc["data"]["incomplete_checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|ic| ic["check"] == "active_work_inventory")
        );
        let default_apply = sb.run(&["uninstall", "--json"], &[]);
        assert_eq!(default_apply.status.code(), Some(1));
        assert_eq!(before_db, stat_file(&db_path));

        let dry_out = sb.run(
            &[
                "uninstall",
                "--dry-run",
                "--continue-with-active-work",
                "--json",
            ],
            &[],
        );
        assert!(dry_out.status.success());
        let dry_doc: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        let dry_pairings = find_left(&dry_doc, "active_management_pairings").unwrap();
        assert_eq!(dry_pairings["completeness"], "unavailable");
        assert_no_count(&dry_pairings, "corrupt DB dry-run pairings");
        assert!(
            !dry_pairings["summary"]
                .as_str()
                .unwrap()
                .contains("no active pairings found")
        );
        assert_eq!(
            find_left(&default_dry_doc, "active_management_pairings").unwrap(),
            dry_pairings
        );
        assert_eq!(before_db, stat_file(&db_path));
        assert!(!sb.state_dir.join("state.sqlite3-wal").exists());
        assert!(!sb.state_dir.join("state.sqlite3-shm").exists());

        let apply_out = sb.run(&["uninstall", "--continue-with-active-work", "--json"], &[]);
        assert!(apply_out.status.success());
        let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
        assert_eq!(
            find_left(&apply_doc, "active_management_pairings").unwrap(),
            dry_pairings
        );
        assert_eq!(before_db, stat_file(&db_path));

        let purge_dry_out = sb.run(
            &[
                "uninstall",
                "--purge-data",
                "--dry-run",
                "--continue-with-active-work",
                "--json",
            ],
            &[],
        );
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["completeness"], "unavailable");
        assert_eq!(dry_desktop["present"], false);
        assert_no_count(&dry_desktop, "corrupt DB purge dry-run");
        assert_eq!(before_db, stat_file(&db_path));

        let purge_apply_out = sb.run(
            &[
                "uninstall",
                "--purge-data",
                "--continue-with-active-work",
                "--json",
            ],
            &[],
        );
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"],
            purge_dry_doc["data"]["left_in_place"]
        );
        assert!(!sb.state_dir.exists());
    }

    // 3. Symlink DB (refused, target untouched; FIX-05 fails closed by default on incomplete
    //    inventory, and preserves Unavailable across default & --purge-data dry-run/apply under
    //    --continue-with-active-work).
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        let ext_db = sb._root.path().join("external-real.sqlite3");
        fs::write(&ext_db, b"external-db-bytes").unwrap();
        symlink(&ext_db, sb.state_dir.join("state.sqlite3")).unwrap();
        let before_ext = stat_file(&ext_db);

        let default_dry = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert_eq!(default_dry.status.code(), Some(1));
        let default_dry_doc: Value = serde_json::from_slice(&default_dry.stdout).unwrap();
        assert_eq!(
            default_dry_doc["data"]["uninstall_impact"]["pause_enforced"],
            true
        );
        let default_apply = sb.run(&["uninstall", "--json"], &[]);
        assert_eq!(default_apply.status.code(), Some(1));
        assert_eq!(before_ext, stat_file(&ext_db));

        let dry_out = sb.run(
            &[
                "uninstall",
                "--dry-run",
                "--continue-with-active-work",
                "--json",
            ],
            &[],
        );
        assert!(dry_out.status.success());
        let dry_doc: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        let dry_pairings = find_left(&dry_doc, "active_management_pairings").unwrap();
        assert_eq!(dry_pairings["completeness"], "unavailable");
        assert_no_count(&dry_pairings, "symlink DB dry-run pairings");
        assert!(
            dry_pairings["summary"]
                .as_str()
                .unwrap()
                .contains("symlink")
        );
        assert_eq!(
            find_left(&default_dry_doc, "active_management_pairings").unwrap(),
            dry_pairings
        );
        assert_eq!(before_ext, stat_file(&ext_db));
        assert!(!sb.state_dir.join("state.sqlite3-wal").exists());
        assert!(!sb.state_dir.join("state.sqlite3-shm").exists());

        let apply_out = sb.run(&["uninstall", "--continue-with-active-work", "--json"], &[]);
        assert!(apply_out.status.success());
        let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
        assert_eq!(
            find_left(&apply_doc, "active_management_pairings").unwrap(),
            dry_pairings
        );
        assert_eq!(before_ext, stat_file(&ext_db));

        let purge_dry_out = sb.run(
            &[
                "uninstall",
                "--purge-data",
                "--dry-run",
                "--continue-with-active-work",
                "--json",
            ],
            &[],
        );
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["completeness"], "unavailable");
        assert_no_count(&dry_desktop, "symlink DB purge dry-run");
        assert_eq!(before_ext, stat_file(&ext_db));

        let purge_apply_out = sb.run(
            &[
                "uninstall",
                "--purge-data",
                "--continue-with-active-work",
                "--json",
            ],
            &[],
        );
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"],
            purge_dry_doc["data"]["left_in_place"]
        );
        assert_eq!(
            before_ext,
            stat_file(&ext_db),
            "external DB symlink target must never be modified or deleted"
        );
    }

    // 4. Missing DB + credentials (chmod 000 credential file proves contents are never read;
    //    Unavailable with candidate list in both default & --purge-data dry-run/apply).
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        let creds_dir = sb.state_dir.join("credentials");
        fs::create_dir_all(&creds_dir).unwrap();
        fs::set_permissions(&creds_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let cred_file = creds_dir.join("claude-desktop.token");
        fs::write(&cred_file, b"unreadable-secret-token\n").unwrap();
        fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o000)).unwrap();

        let dry_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert!(dry_out.status.success());
        let dry_doc: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        let dry_pairings = find_left(&dry_doc, "active_management_pairings").unwrap();
        assert_eq!(dry_pairings["completeness"], "unavailable");
        assert_eq!(dry_pairings["present"], true);
        assert_no_count(&dry_pairings, "missing DB + cred dry-run");
        assert_eq!(
            dry_pairings["items"],
            json!(["claude-desktop (credential file present)"])
        );
        assert!(!sb.state_dir.join("state.sqlite3").exists());

        let apply_out = sb.run(&["uninstall", "--json"], &[]);
        assert!(apply_out.status.success());
        let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
        assert_eq!(
            find_left(&apply_doc, "active_management_pairings").unwrap(),
            dry_pairings
        );

        let purge_dry_out = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["completeness"], "unavailable");
        assert_eq!(dry_desktop["present"], true);
        assert_no_count(&dry_desktop, "missing DB + cred purge dry-run");
        assert_eq!(dry_desktop["items"], json!(["claude-desktop"]));

        let purge_apply_out = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"],
            purge_dry_doc["data"]["left_in_place"]
        );
        assert!(!sb.state_dir.exists());
    }

    // 5. Uncheckpointed WAL (zero byte & zero mtime change on DB/-wal/-shm across dry-run and
    //    default uninstall apply; crash-leftover WAL dry-run & --purge-data apply match identically).
    {
        let sb_live = RetentionSandbox::new();
        sb_live.install_mock_tools();
        let store = Store::open(&sb_live.state_dir, now).unwrap();
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO management_clients (client_id, client_type, display_name, origin_requirement, credential_hash, paired_at)
                 VALUES ('wal-client', 'claude_desktop', 'Claude Desktop', 'local', X'0102', ?1)",
                [now],
            )
            .unwrap();
        let live_creds = sb_live.state_dir.join("credentials");
        fs::create_dir_all(&live_creds).unwrap();
        fs::set_permissions(&live_creds, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(live_creds.join("wal-client.token"), b"wal-secret\n").unwrap();

        let db_path = sb_live.state_dir.join("state.sqlite3");
        let wal_path = sb_live.state_dir.join("state.sqlite3-wal");
        let shm_path = sb_live.state_dir.join("state.sqlite3-shm");
        assert!(fs::metadata(&wal_path).unwrap().len() > 0);
        assert!(shm_path.is_file());
        let before_live = (
            stat_file(&db_path),
            stat_file(&wal_path),
            stat_file(&shm_path),
        );

        let dry_out = sb_live.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert!(dry_out.status.success());
        let dry_doc: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        let dry_pairings = find_left(&dry_doc, "active_management_pairings").unwrap();
        assert_eq!(dry_pairings["completeness"], "main_database_only");
        assert_no_count(&dry_pairings, "uncheckpointed WAL dry-run");
        assert_eq!(
            before_live,
            (
                stat_file(&db_path),
                stat_file(&wal_path),
                stat_file(&shm_path),
            ),
            "uninstall --dry-run must not mutate DB/-wal/-shm bytes or mtime"
        );

        let apply_out = sb_live.run(&["uninstall", "--json"], &[]);
        assert!(apply_out.status.success());
        let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
        assert_eq!(
            find_left(&apply_doc, "active_management_pairings").unwrap(),
            dry_pairings
        );
        assert_eq!(
            before_live,
            (
                stat_file(&db_path),
                stat_file(&wal_path),
                stat_file(&shm_path),
            ),
            "default uninstall apply must not mutate DB/-wal/-shm bytes or mtime"
        );

        // Copy crash-leftover uncheckpointed DB/-wal/-shm before dropping Store so WAL stays > 0.
        let sb_crash = RetentionSandbox::new();
        sb_crash.install_mock_tools();
        fs::copy(&db_path, sb_crash.state_dir.join("state.sqlite3")).unwrap();
        fs::copy(&wal_path, sb_crash.state_dir.join("state.sqlite3-wal")).unwrap();
        fs::copy(&shm_path, sb_crash.state_dir.join("state.sqlite3-shm")).unwrap();
        let crash_creds = sb_crash.state_dir.join("credentials");
        fs::create_dir_all(&crash_creds).unwrap();
        fs::set_permissions(&crash_creds, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(crash_creds.join("wal-client.token"), b"wal-secret\n").unwrap();
        drop(store);

        let crash_db = sb_crash.state_dir.join("state.sqlite3");
        let crash_wal = sb_crash.state_dir.join("state.sqlite3-wal");
        let crash_shm = sb_crash.state_dir.join("state.sqlite3-shm");
        let before_crash = (
            stat_file(&crash_db),
            stat_file(&crash_wal),
            stat_file(&crash_shm),
        );

        let purge_dry_out =
            sb_crash.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["completeness"], "main_database_only");
        assert_eq!(dry_desktop["present"], true);
        assert_no_count(&dry_desktop, "uncheckpointed WAL purge dry-run");
        assert_eq!(dry_desktop["items"], json!(["wal-client"]));
        assert_eq!(
            before_crash,
            (
                stat_file(&crash_db),
                stat_file(&crash_wal),
                stat_file(&crash_shm),
            ),
            "purge --dry-run must not mutate DB/-wal/-shm bytes or mtime"
        );

        let purge_apply_out = sb_crash.run(&["uninstall", "--purge-data", "--json"], &[]);
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"],
            purge_dry_doc["data"]["left_in_place"]
        );
        assert!(!sb_crash.state_dir.exists());
    }

    // 6. Symlinked `-wal` sidecar degrades to Unavailable (NEVER Complete/MainDatabaseOnly or
    //    falsely claiming uncheckpointed transactions); FIX-05 fails closed by default on
    //    incomplete inventory and succeeds identically across dry-run & apply under
    //    --continue-with-active-work.
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        {
            let store = Store::open(&sb.state_dir, now).unwrap();
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let db_path = sb.state_dir.join("state.sqlite3");
        let wal_path = sb.state_dir.join("state.sqlite3-wal");
        let shm_path = sb.state_dir.join("state.sqlite3-shm");
        let _ = fs::remove_file(&wal_path);
        let _ = fs::remove_file(&shm_path);
        let ext_wal = sb._root.path().join("external-wal");
        fs::write(&ext_wal, b"external-wal-data").unwrap();
        symlink(&ext_wal, &wal_path).unwrap();
        let before_db = stat_file(&db_path);
        let before_ext_wal = stat_file(&ext_wal);

        let default_dry = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert_eq!(default_dry.status.code(), Some(1));
        let default_dry_doc: Value = serde_json::from_slice(&default_dry.stdout).unwrap();
        assert_eq!(
            default_dry_doc["data"]["uninstall_impact"]["pause_enforced"],
            true
        );

        let dry_out = sb.run(
            &[
                "uninstall",
                "--dry-run",
                "--continue-with-active-work",
                "--json",
            ],
            &[],
        );
        assert!(dry_out.status.success());
        let dry_doc: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        let dry_pairings = find_left(&dry_doc, "active_management_pairings").unwrap();
        assert_eq!(dry_pairings["completeness"], "unavailable");
        assert_no_count(&dry_pairings, "symlink WAL dry-run");
        assert!(
            !dry_pairings["summary"]
                .as_str()
                .unwrap()
                .contains("uncheckpointed")
        );
        assert_eq!(
            find_left(&default_dry_doc, "active_management_pairings").unwrap(),
            dry_pairings
        );
        assert_eq!(before_db, stat_file(&db_path));
        assert_eq!(before_ext_wal, stat_file(&ext_wal));
        assert!(!shm_path.exists());

        let purge_dry_out = sb.run(
            &[
                "uninstall",
                "--purge-data",
                "--dry-run",
                "--continue-with-active-work",
                "--json",
            ],
            &[],
        );
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["completeness"], "unavailable");
        assert_no_count(&dry_desktop, "symlink WAL purge dry-run");

        let purge_apply_out = sb.run(
            &[
                "uninstall",
                "--purge-data",
                "--continue-with-active-work",
                "--json",
            ],
            &[],
        );
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"],
            purge_dry_doc["data"]["left_in_place"]
        );
        assert_eq!(before_ext_wal, stat_file(&ext_wal));
    }

    // 7. Credential scan failure:
    //    (a) unreadable chmod 000 credentials/ directory (dry-run + default uninstall + purge dry-run)
    //    (b) non-directory credentials path (dry-run + default uninstall + purge dry-run & apply)
    if unsafe { libc::geteuid() } != 0 {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        let creds_dir = sb.state_dir.join("credentials");
        fs::create_dir_all(&creds_dir).unwrap();
        fs::write(creds_dir.join("hidden-by-perms.token"), b"secret").unwrap();
        fs::set_permissions(&creds_dir, fs::Permissions::from_mode(0o000)).unwrap();

        let dry_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        let dry_txt = sb.run(&["uninstall", "--dry-run"], &[]);
        let apply_out = sb.run(&["uninstall", "--json"], &[]);
        let purge_dry_out = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);

        fs::set_permissions(&creds_dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(dry_out.status.success());
        assert!(dry_txt.status.success());
        assert!(apply_out.status.success());
        assert!(purge_dry_out.status.success());

        let dry_doc: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        let dry_pairings = find_left(&dry_doc, "active_management_pairings").unwrap();
        assert_eq!(dry_pairings["completeness"], "unavailable");
        assert_eq!(dry_pairings["present"], false);
        assert_no_count(&dry_pairings, "chmod 000 credentials dry-run");
        assert!(
            !dry_pairings["summary"]
                .as_str()
                .unwrap()
                .contains("no active pairings found"),
            "unreadable credentials/ must never report no active pairings found: {dry_pairings}"
        );
        assert!(
            !String::from_utf8_lossy(&dry_txt.stdout).contains("no active pairings found"),
            "text preview must not falsely report no active pairings found"
        );

        let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
        assert_eq!(
            find_left(&apply_doc, "active_management_pairings").unwrap(),
            dry_pairings
        );

        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["completeness"], "unavailable");
        assert_no_count(&dry_desktop, "chmod 000 credentials purge dry-run");
    }
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        fs::write(sb.state_dir.join("credentials"), b"not-a-directory").unwrap();

        let dry_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert!(dry_out.status.success());
        let dry_doc: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        let dry_pairings = find_left(&dry_doc, "active_management_pairings").unwrap();
        assert_eq!(dry_pairings["completeness"], "unavailable");
        assert_no_count(&dry_pairings, "non-dir credentials dry-run");
        assert!(
            !dry_pairings["summary"]
                .as_str()
                .unwrap()
                .contains("no active pairings found")
        );

        let apply_out = sb.run(&["uninstall", "--json"], &[]);
        assert!(apply_out.status.success());
        let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
        assert_eq!(
            find_left(&apply_doc, "active_management_pairings").unwrap(),
            dry_pairings
        );

        let purge_dry_out = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["completeness"], "unavailable");
        assert_no_count(&dry_desktop, "non-dir credentials purge dry-run");

        let purge_apply_out = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"],
            purge_dry_doc["data"]["left_in_place"]
        );
        assert!(!sb.state_dir.exists());
    }

    // 8. `state` symlink purge:
    //    (a) symlinked state_dir -> external target with confirmed checkpointed DB pairing
    //    (b) symlinked state_dir -> external target with missing DB + credential file (Unavailable)
    //    In BOTH cases, dry-run & apply match identically, copy clarifies only the symlink is
    //    unlinked and the external target is preserved, and external files remain byte/mtime-intact!
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        fs::remove_dir_all(&sb.state_dir).unwrap();
        let ext_state = sb._root.path().join("external-state-verified");
        fs::create_dir_all(&ext_state).unwrap();
        fs::set_permissions(&ext_state, fs::Permissions::from_mode(0o700)).unwrap();
        {
            let mut store = Store::open(&ext_state, now).unwrap();
            store
                .upsert_management_client(
                    "claude-desktop",
                    "claude-desktop",
                    "Claude Desktop",
                    "claude-policy",
                    &[0xaa; 32],
                    now,
                )
                .unwrap();
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let _ = fs::remove_file(ext_state.join("state.sqlite3-wal"));
        let _ = fs::remove_file(ext_state.join("state.sqlite3-shm"));
        let ext_creds = ext_state.join("credentials");
        fs::create_dir_all(&ext_creds).unwrap();
        let ext_cred_file = ext_creds.join("claude-desktop.token");
        fs::write(&ext_cred_file, b"external-cred-must-survive\n").unwrap();
        symlink(&ext_state, &sb.state_dir).unwrap();

        let ext_db = ext_state.join("state.sqlite3");
        let before_ext = (stat_file(&ext_db), stat_file(&ext_cred_file));

        let nonpurge_dry_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert!(nonpurge_dry_out.status.success());
        let nonpurge_dry_doc: Value = serde_json::from_slice(&nonpurge_dry_out.stdout).unwrap();
        let nonpurge_pairings = find_left(&nonpurge_dry_doc, "active_management_pairings").unwrap();
        let nonpurge_next = nonpurge_pairings["next_step"].as_str().unwrap_or_default();
        assert!(
            nonpurge_next.contains("only unlinks the state directory symlink")
                && nonpurge_next.contains("external target directory intact")
                && !nonpurge_next.contains("(or `patmat uninstall --purge-data`"),
            "8(a) symlink state_dir non-purge next_step must clarify --purge-data preserves external target: {nonpurge_next}"
        );
        assert_eq!(before_ext, (stat_file(&ext_db), stat_file(&ext_cred_file)));

        let purge_dry_out = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["present"], true);
        assert_eq!(dry_desktop["count"], 1);
        assert!(
            dry_desktop.get("completeness").is_none() || dry_desktop["completeness"].is_null(),
            "verified success-state JSON should keep completeness omitted: {dry_desktop}"
        );
        assert_eq!(dry_desktop["items"], json!(["claude-desktop"]));
        let summary = dry_desktop["summary"].as_str().unwrap();
        assert!(
            !summary.contains("will be purged") && !summary.contains("will be deleted"),
            "symlink state purge must not claim external credentials will be purged/deleted: {summary}"
        );
        assert!(
            summary.contains("symlink")
                && summary.contains("unlinked")
                && summary.contains("preserved"),
            "symlink state purge must clarify unlink & external preservation: {summary}"
        );
        assert_eq!(before_ext, (stat_file(&ext_db), stat_file(&ext_cred_file)));
        assert!(
            fs::symlink_metadata(&sb.state_dir)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let purge_dry_txt = sb.run(&["uninstall", "--purge-data", "--dry-run"], &[]);
        assert!(purge_dry_txt.status.success());
        let dry_txt_str = String::from_utf8_lossy(&purge_dry_txt.stdout);
        assert!(
            !dry_txt_str.contains("will be purged") && !dry_txt_str.contains("will be deleted"),
            "symlink state purge text must not claim credentials are deleted:\n{dry_txt_str}"
        );

        let purge_apply_out = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"], purge_dry_doc["data"]["left_in_place"],
            "apply must reuse pre-deletion planned left_in_place verbatim for symlink state purge"
        );
        assert!(
            fs::symlink_metadata(&sb.state_dir).is_err(),
            "state_dir symlink itself must be unlinked"
        );
        assert_eq!(
            before_ext,
            (stat_file(&ext_db), stat_file(&ext_cred_file)),
            "external state target DB and credentials must remain untouched after symlink purge"
        );
    }
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        fs::remove_dir_all(&sb.state_dir).unwrap();
        let ext_state = sb._root.path().join("external-state-cred-only");
        let ext_creds = ext_state.join("credentials");
        fs::create_dir_all(&ext_creds).unwrap();
        let ext_cred_file = ext_creds.join("claude-desktop.token");
        fs::write(&ext_cred_file, b"external-unverified-cred\n").unwrap();
        symlink(&ext_state, &sb.state_dir).unwrap();
        let before_cred = stat_file(&ext_cred_file);

        let nonpurge_dry_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert!(nonpurge_dry_out.status.success());
        let nonpurge_dry_doc: Value = serde_json::from_slice(&nonpurge_dry_out.stdout).unwrap();
        let nonpurge_pairings = find_left(&nonpurge_dry_doc, "active_management_pairings").unwrap();
        let nonpurge_next = nonpurge_pairings["next_step"].as_str().unwrap_or_default();
        assert!(
            nonpurge_next.contains("only unlinks the state directory symlink")
                && nonpurge_next.contains("external target directory intact")
                && !nonpurge_next.contains("(or `patmat uninstall --purge-data`"),
            "8(b) symlink state_dir non-purge next_step must clarify --purge-data preserves external target: {nonpurge_next}"
        );
        assert_eq!(before_cred, stat_file(&ext_cred_file));

        let purge_dry_out = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["completeness"], "unavailable");
        assert_eq!(dry_desktop["present"], true);
        assert_no_count(&dry_desktop, "symlink state cred-only purge dry-run");
        assert_eq!(dry_desktop["items"], json!(["claude-desktop"]));
        let summary = dry_desktop["summary"].as_str().unwrap();
        assert!(
            !summary.contains("will be purged")
                && !summary.contains("will be deleted")
                && summary.contains("symlink")
                && summary.contains("unlinked")
                && summary.contains("preserved"),
            "unexpected symlink state cred-only summary: {summary}"
        );

        let purge_apply_out = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"],
            purge_dry_doc["data"]["left_in_place"]
        );
        assert!(fs::symlink_metadata(&sb.state_dir).is_err());
        assert_eq!(before_cred, stat_file(&ext_cred_file));
    }

    // 8(c). Dangling `patmat_state_dir` symlink -> MUST degrade long_term_cards,
    //       history_and_logs (present=true), active_management_pairings, and purge
    //       desktop_app_configs to Unavailable (never Complete/count=0/"no active pairings found"),
    //       and `--purge-data` unlinks only the dangling symlink with dry-run/apply parity.
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        fs::remove_dir_all(&sb.state_dir).unwrap();
        let missing_target = sb._root.path().join("unmounted-dotfiles-state");
        symlink(&missing_target, &sb.state_dir).unwrap();

        let dry_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert!(dry_out.status.success());
        let dry_doc: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        let dry_cards = find_left(&dry_doc, "long_term_cards").unwrap();
        let dry_history = find_left(&dry_doc, "history_and_logs").unwrap();
        let dry_pairings = find_left(&dry_doc, "active_management_pairings").unwrap();
        assert_eq!(dry_cards["completeness"], "unavailable");
        assert_eq!(dry_cards["present"], false);
        assert_no_count(&dry_cards, "dangling state symlink cards dry-run");
        assert_eq!(dry_history["present"], true);
        assert_eq!(dry_history["completeness"], "unavailable");
        assert_no_count(&dry_history, "dangling state symlink history dry-run");
        assert_eq!(dry_pairings["completeness"], "unavailable");
        assert_eq!(dry_pairings["present"], false);
        assert_no_count(&dry_pairings, "dangling state symlink pairings dry-run");
        assert!(
            !dry_pairings["summary"]
                .as_str()
                .unwrap()
                .contains("no active pairings found"),
            "dangling state symlink must not report no active pairings found: {dry_pairings}"
        );
        let dry_pairings_next = dry_pairings["next_step"].as_str().unwrap_or_default();
        assert!(
            dry_pairings_next.contains("only unlinks the state directory symlink")
                && dry_pairings_next.contains("external target directory intact")
                && !dry_pairings_next.contains("or run `patmat uninstall --purge-data`"),
            "8(c) dangling symlink state_dir non-purge next_step must clarify --purge-data preserves external target: {dry_pairings_next}"
        );

        let apply_out = sb.run(&["uninstall", "--json"], &[]);
        assert!(apply_out.status.success());
        let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
        assert_eq!(
            apply_doc["data"]["left_in_place"], dry_doc["data"]["left_in_place"],
            "default uninstall apply must match dry-run for dangling state symlink"
        );
        assert!(
            fs::symlink_metadata(&sb.state_dir)
                .unwrap()
                .file_type()
                .is_symlink(),
            "default uninstall must preserve dangling state symlink"
        );

        let purge_dry_out = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["completeness"], "unavailable");
        assert_eq!(dry_desktop["present"], false);
        assert_no_count(&dry_desktop, "dangling state symlink purge dry-run");
        let summary = dry_desktop["summary"].as_str().unwrap();
        assert!(
            !summary.contains("will be purged")
                && !summary.contains("will be deleted")
                && summary.contains("symlink")
                && summary.contains("unlinked")
                && summary.contains("preserved"),
            "unexpected dangling state symlink purge summary: {summary}"
        );
        assert!(
            dry_desktop["next_step"]
                .as_str()
                .unwrap()
                .contains("external state target directory"),
            "expected external target reminder in next_step: {dry_desktop}"
        );

        let purge_apply_out = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"], purge_dry_doc["data"]["left_in_place"],
            "purge apply must match dry-run verbatim for dangling state symlink"
        );
        assert!(
            fs::symlink_metadata(&sb.state_dir).is_err(),
            "dangling state symlink itself must be unlinked by --purge-data"
        );
    }

    // 8(d). Non-directory `patmat_state_dir` symlink (symlink -> regular file) -> fails closed
    //       on uninspectable manifest (`ENOTDIR`), still reports `Unavailable` across
    //       cards/history/pairings and `--purge-data --dry-run` desktop_app_configs, and leaves
    //       the external regular file untouched.
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        fs::remove_dir_all(&sb.state_dir).unwrap();
        let ext_file = sb._root.path().join("not-a-state-dir.txt");
        fs::write(&ext_file, b"external-regular-file\n").unwrap();
        symlink(&ext_file, &sb.state_dir).unwrap();
        let before_file = stat_file(&ext_file);

        let dry_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert!(
            !dry_out.status.success(),
            "non-directory state_dir symlink must fail closed on uninspectable manifest"
        );
        let dry_doc: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        assert_eq!(dry_doc["ok"], false);
        assert!(
            dry_doc["data"]["parse_errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["format"] == "manifest"),
            "expected manifest parse_error for non-directory state_dir symlink: {dry_doc}"
        );
        let dry_cards = find_left(&dry_doc, "long_term_cards").unwrap();
        let dry_history = find_left(&dry_doc, "history_and_logs").unwrap();
        let dry_pairings = find_left(&dry_doc, "active_management_pairings").unwrap();
        assert_eq!(dry_cards["completeness"], "unavailable");
        assert_no_count(&dry_cards, "non-dir state symlink cards dry-run");
        assert_eq!(dry_history["present"], true);
        assert_eq!(dry_history["completeness"], "unavailable");
        assert_eq!(dry_pairings["completeness"], "unavailable");
        assert_eq!(dry_pairings["present"], false);
        assert_no_count(&dry_pairings, "non-dir state symlink pairings dry-run");
        assert!(
            !dry_pairings["summary"]
                .as_str()
                .unwrap()
                .contains("no active pairings found")
        );

        let purge_dry_out = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
        assert!(!purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["completeness"], "unavailable");
        assert_eq!(dry_desktop["present"], false);
        assert_no_count(&dry_desktop, "non-dir state symlink purge dry-run");
        assert_eq!(before_file, stat_file(&ext_file));
    }

    // 8(e). Regular `patmat_state_dir` containing a nested `credentials` symlink -> external dir
    //       with a sentinel `.token` file: non-purge reports Unavailable with next_step clarifying
    //       `--purge-data` preserves any external target outside the state directory; purge dry-run
    //       and apply match verbatim, never claim external pairing credentials will be purged/deleted,
    //       remove local `state_dir`, and preserve the external sentinel byte/mtime-intact!
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        let ext_creds = sb._root.path().join("external-nested-creds");
        fs::create_dir_all(&ext_creds).unwrap();
        let ext_token = ext_creds.join("claude-desktop.token");
        fs::write(&ext_token, b"nested-cred-symlink-sentinel\n").unwrap();
        symlink(&ext_creds, sb.state_dir.join("credentials")).unwrap();
        let before_token = stat_file(&ext_token);

        let dry_out = sb.run(&["uninstall", "--dry-run", "--json"], &[]);
        assert!(dry_out.status.success());
        let dry_doc: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        let dry_pairings = find_left(&dry_doc, "active_management_pairings").unwrap();
        assert_eq!(dry_pairings["completeness"], "unavailable");
        assert_eq!(dry_pairings["present"], false);
        assert_no_count(&dry_pairings, "nested credentials symlink dry-run pairings");
        let dry_next = dry_pairings["next_step"].as_str().unwrap_or_default();
        assert!(
            dry_next.contains("removes local state and unlinks the `credentials` symlink")
                && dry_next.contains("preserving any external target outside the state directory"),
            "nested credentials symlink non-purge next_step must clarify external target preservation: {dry_next}"
        );
        assert_eq!(before_token, stat_file(&ext_token));

        let apply_out = sb.run(&["uninstall", "--json"], &[]);
        assert!(apply_out.status.success());
        let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
        assert_eq!(
            find_left(&apply_doc, "active_management_pairings").unwrap(),
            dry_pairings
        );
        assert_eq!(before_token, stat_file(&ext_token));

        let purge_dry_out = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_state_item = purge_dry_doc["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == "personal:state")
            .expect("expected personal:state item");
        let state_summary = dry_state_item["summary"].as_str().unwrap();
        assert!(
            state_summary.contains("unlink symlinked credentials entry")
                && state_summary.contains("outside the state directory preserved")
                && !state_summary.contains("backups & credentials"),
            "nested credentials symlink personal:state summary must not claim external credentials are removed: {state_summary}"
        );

        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["completeness"], "unavailable");
        assert_eq!(dry_desktop["present"], false);
        assert_no_count(&dry_desktop, "nested credentials symlink purge dry-run");
        let desktop_summary = dry_desktop["summary"].as_str().unwrap();
        assert!(
            !desktop_summary.contains("pairing credentials will be purged")
                && !desktop_summary.contains("will be deleted")
                && desktop_summary.contains("local state directory will be purged")
                && desktop_summary.contains("credentials symlink is unlinked only")
                && desktop_summary.contains("outside the state directory is preserved"),
            "unexpected nested credentials symlink desktop_app_configs summary: {desktop_summary}"
        );
        let desktop_next = dry_desktop["next_step"].as_str().unwrap_or_default();
        assert!(
            desktop_next.contains("external credentials target directory")
                && desktop_next.contains("outside the state directory")
                && desktop_next.contains("patmat-manage"),
            "unexpected nested credentials symlink desktop_app_configs next_step: {desktop_next}"
        );
        assert_eq!(before_token, stat_file(&ext_token));

        let purge_dry_txt = sb.run(&["uninstall", "--purge-data", "--dry-run"], &[]);
        assert!(purge_dry_txt.status.success());
        let dry_txt_str = String::from_utf8_lossy(&purge_dry_txt.stdout);
        assert!(
            !dry_txt_str.contains("pairing credentials will be purged")
                && !dry_txt_str.contains("will be deleted")
                && dry_txt_str.contains("credentials symlink is unlinked only"),
            "nested credentials symlink purge text must distinguish local purge vs external credentials preservation:\n{dry_txt_str}"
        );

        let purge_apply_out = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"], purge_dry_doc["data"]["left_in_place"],
            "purge apply must match dry-run verbatim for nested credentials symlink"
        );
        assert!(
            fs::symlink_metadata(&sb.state_dir).is_err(),
            "local state_dir must be removed by --purge-data"
        );
        assert_eq!(
            before_token,
            stat_file(&ext_token),
            "external credentials sentinel must remain byte- and mtime-intact after --purge-data"
        );
    }

    // 9. Success-state non-symlink `--purge-data` consistency check (JSON compatibility:
    //    completeness omitted, count=1, summary says credentials will be purged, dry-run == apply).
    {
        let sb = RetentionSandbox::new();
        sb.install_mock_tools();
        {
            let mut store = Store::open(&sb.state_dir, now).unwrap();
            store
                .upsert_management_client(
                    "claude-desktop",
                    "claude-desktop",
                    "Claude Desktop",
                    "claude-policy",
                    &[0xbb; 32],
                    now,
                )
                .unwrap();
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let _ = fs::remove_file(sb.state_dir.join("state.sqlite3-wal"));
        let _ = fs::remove_file(sb.state_dir.join("state.sqlite3-shm"));

        let purge_dry_out = sb.run(&["uninstall", "--purge-data", "--dry-run", "--json"], &[]);
        assert!(purge_dry_out.status.success());
        let purge_dry_doc: Value = serde_json::from_slice(&purge_dry_out.stdout).unwrap();
        let dry_desktop = find_left(&purge_dry_doc, "desktop_app_configs").unwrap();
        assert_eq!(dry_desktop["present"], true);
        assert_eq!(dry_desktop["count"], 1);
        assert!(
            dry_desktop.get("completeness").is_none() || dry_desktop["completeness"].is_null(),
            "verified success-state JSON should keep completeness omitted: {dry_desktop}"
        );
        assert!(
            dry_desktop["summary"]
                .as_str()
                .unwrap()
                .contains("will be purged")
        );

        let purge_apply_out = sb.run(&["uninstall", "--purge-data", "--json"], &[]);
        assert!(purge_apply_out.status.success());
        let purge_apply_doc: Value = serde_json::from_slice(&purge_apply_out.stdout).unwrap();
        assert_eq!(
            purge_apply_doc["data"]["left_in_place"],
            purge_dry_doc["data"]["left_in_place"]
        );
        assert!(!sb.state_dir.exists());
    }
}
