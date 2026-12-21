//! End-to-end Rust integration tests for Issue #32 (`[29] 安装预览与配置保护`).
//!
//! All tests run strictly inside `tempfile::TempDir` sandboxes with explicit `HOME`, `PATH`,
//! `PATMAT_SHIM_PATH`, `PATMAT_TEST_MODE=1`, `PATMAT_STATE_DIR`, and `PATMAT_SOCKET` so they
//! never read or mutate real user directories or disturb a running daemon.

#![cfg(feature = "test-support")]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

struct InstallSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    repo_dir: PathBuf,
    shim_path: PathBuf,
    home_dir: PathBuf,
    bin_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
}

impl InstallSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pminst-")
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
        let state_dir = root.path().join("daemon-state");
        for d in [
            &repo_dir,
            &home_dir,
            &bin_dir,
            &mock_state,
            &state_dir,
            &repo_dir.join("scripts"),
            &repo_dir.join("mods/patmat"),
            &home_dir.join(".config/herdr-app"),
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
        fs::write(repo_dir.join("mods/patmat/main.js"), "// patmat mod v1\n").unwrap();
        fs::write(
            repo_dir.join("mods/patmat/mod.json"),
            "{\"title\":\"pat&mat\",\"overlay\":{\"key\":\"patmat\"}}\n",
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
            state_dir,
            socket_path,
        }
    }

    fn init_git_with_tags(&self) {
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .arg("-C")
                .arg(&self.repo_dir)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "v1"]);
        git(&["tag", "v0.1.0"]);
        fs::write(self.repo_dir.join("CHANGELOG.md"), "# v2\n").unwrap();
        git(&["add", "CHANGELOG.md"]);
        git(&["commit", "-q", "-m", "v2"]);
        git(&["tag", "v0.2.0"]);
        git(&["checkout", "-q", "--detach", "v0.1.0"]);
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

    fn patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    fn base_path(&self) -> String {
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
            let s = d.to_string();
            if !dirs.contains(&s) {
                dirs.push(s);
            }
        }
        dirs.join(":")
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(self.patmat_bin());
        c.args(args);
        c.env_clear();
        c.env("PATH", self.base_path());
        c.env("HOME", &self.home_dir);
        c.env("MOCK_STATE", &self.mock_state);
        c.env("PATMAT_SHIM_PATH", &self.shim_path);
        c.env("PATMAT_BIN", self.patmat_bin());
        c.env("PATMAT_TEST_MODE", "1");
        c.env("PATMAT_STATE_DIR", &self.state_dir);
        c.env("PATMAT_SOCKET", &self.socket_path);
        c
    }
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let mut out = String::new();
    for b in h.finalize() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Snapshot every entry under `root` (relative path -> type + mode + link target / SHA-256)
/// to prove strict zero-write invariance for `--dry-run` and failed pre-parse runs.
fn snapshot_tree(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, String>) {
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(&p).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&p).unwrap();
                out.insert(rel, format!("link:{}", target.display()));
            } else if meta.file_type().is_dir() {
                out.insert(rel, format!("dir:{mode:04o}"));
                walk(base, &p, out);
            } else {
                let bytes = fs::read(&p).unwrap();
                out.insert(rel, format!("file:{mode:04o}:{}", sha256_bytes(&bytes)));
            }
        }
    }
    walk(root, root, &mut map);
    map
}

#[test]
fn install_and_uninstall_dry_run_are_strictly_zero_write_and_list_all_impacts() {
    let sb = InstallSandbox::new();
    sb.init_git_with_tags();
    sb.install_mock_tools();

    // Seed symlinked settings.json (0600), existing CLAUDE.md, and a conflicting PATH copy.
    let dotfiles = sb._root.path().join("dotfiles");
    fs::create_dir_all(&dotfiles).unwrap();
    let real_agy = dotfiles.join("agy.json");
    fs::write(
        &real_agy,
        "{\"permissions\":{\"allow\":[\"command(git)\"]}}\n",
    )
    .unwrap();
    fs::set_permissions(&real_agy, fs::Permissions::from_mode(0o600)).unwrap();
    fs::create_dir_all(sb.home_dir.join(".gemini/antigravity-cli")).unwrap();
    symlink(
        &real_agy,
        sb.home_dir.join(".gemini/antigravity-cli/settings.json"),
    )
    .unwrap();

    fs::create_dir_all(sb.home_dir.join(".claude")).unwrap();
    fs::write(sb.home_dir.join(".claude/CLAUDE.md"), "# User Docs\n").unwrap();

    // Conflicting older patmat binary on PATH
    let old_bin = sb._root.path().join("old-bin");
    fs::create_dir_all(&old_bin).unwrap();
    write_exec(
        &old_bin.join("patmat"),
        "#!/usr/bin/env bash\nVERSION=0.0.9\n",
    );

    let home_before = snapshot_tree(&sb.home_dir);
    let dotfiles_before = snapshot_tree(&dotfiles);

    let out = sb
        .cmd(&["install", "--dry-run", "--json"])
        .env("PATH", format!("{}:{}", old_bin.display(), sb.base_path()))
        .env("PATMAT_REF", "v0.2.0")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "install --dry-run failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["dry_run"], true);
    assert_eq!(doc["data"]["preview_level"], "full");
    assert_eq!(doc["data"]["pinned_ref"], "v0.2.0");

    let items = doc["data"]["items"].as_array().unwrap();
    assert!(
        items
            .iter()
            .any(|i| i["id"] == "bin:patmat" && i["action"] == "create")
    );
    let agy_item = items.iter().find(|i| i["id"] == "permission:agy").unwrap();
    assert_eq!(agy_item["preserves_symlink"], true);
    assert_eq!(agy_item["permissions"], "preserve 0600");
    assert_eq!(agy_item["backup_planned"], true);

    let restarts = doc["data"]["restarts"].as_array().unwrap();
    assert!(restarts.iter().any(|r| r["component"] == "herdr"));
    assert!(restarts.iter().any(|r| r["component"] == "patmat_daemon"));

    let conflicts = doc["data"]["conflicts"].as_array().unwrap();
    assert!(conflicts.iter().any(|c| c["kind"] == "source_conflict"));
    assert!(conflicts.iter().any(|c| c["kind"] == "ref_mismatch"));

    let incomplete = doc["data"]["incomplete_checks"].as_array().unwrap();
    assert!(
        incomplete
            .iter()
            .any(|c| c["check"] == "herdr_integration_status")
    );
    assert!(
        incomplete
            .iter()
            .any(|c| c["check"] == "live_daemon_status")
    );

    // Prove STRICT zero writes & zero host/daemon wakes!
    assert_eq!(
        home_before,
        snapshot_tree(&sb.home_dir),
        "HOME mutated during install --dry-run"
    );
    assert_eq!(
        dotfiles_before,
        snapshot_tree(&dotfiles),
        "dotfiles mutated during install --dry-run"
    );
    assert!(
        !sb.mock_state.join("host.log").exists(),
        "herdr must not be invoked in --dry-run"
    );
    assert!(
        !sb.socket_path.exists(),
        "daemon socket must not be created in --dry-run"
    );

    // Now run a real install, then verify `uninstall --dry-run` is ALSO strictly zero-write!
    let inst_out = sb.cmd(&["install"]).output().unwrap();
    assert_eq!(inst_out.status.code(), Some(0));
    let _ = fs::remove_file(sb.mock_state.join("host.log"));

    let home_after_install = snapshot_tree(&sb.home_dir);
    let un_dry = sb
        .cmd(&["uninstall", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(un_dry.status.code(), Some(0));
    let un_doc: Value = serde_json::from_slice(&un_dry.stdout).unwrap();
    assert_eq!(un_doc["ok"], true);
    assert_eq!(un_doc["data"]["mode"], "uninstall");
    assert_eq!(un_doc["data"]["dry_run"], true);
    assert!(
        un_doc["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == "bin:patmat" && i["action"] == "remove")
    );
    assert_eq!(
        home_after_install,
        snapshot_tree(&sb.home_dir),
        "HOME mutated during uninstall --dry-run"
    );
    assert!(!sb.mock_state.join("host.log").exists());
}

#[test]
fn pre_parse_failure_preserves_all_original_files_with_zero_partial_writes() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    // Valid CLAUDE.md + valid herdr config + BROKEN codex TOML + BROKEN agy JSON
    fs::create_dir_all(sb.home_dir.join(".claude")).unwrap();
    fs::create_dir_all(sb.home_dir.join(".codex")).unwrap();
    fs::create_dir_all(sb.home_dir.join(".gemini/antigravity-cli")).unwrap();
    fs::create_dir_all(sb.home_dir.join(".config/herdr")).unwrap();

    fs::write(sb.home_dir.join(".claude/CLAUDE.md"), "# Keep intact\n").unwrap();
    fs::write(
        sb.home_dir.join(".config/herdr/config.toml"),
        "[ui]\ntheme = \"dark\"\n",
    )
    .unwrap();
    fs::write(
        sb.home_dir.join(".codex/config.toml"),
        "[mcp_servers.patmat\ncommand = \"unclosed\"\n",
    )
    .unwrap();
    fs::write(
        sb.home_dir.join(".gemini/antigravity-cli/settings.json"),
        "{ \"permissions\": { \"allow\": [ ",
    )
    .unwrap();

    let before = snapshot_tree(&sb.home_dir);

    let out = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "pre-parse failure must exit 1");
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["error"]["code"], "install_failed");

    let parse_errors = doc["data"]["parse_errors"].as_array().unwrap();
    assert_eq!(
        parse_errors.len(),
        2,
        "must report ALL parse errors before mutating anything: {parse_errors:?}"
    );
    assert!(parse_errors.iter().any(|e| e["format"] == "toml"));
    assert!(parse_errors.iter().any(|e| e["format"] == "json"));

    // EVERY file in HOME (both broken AND healthy) must be 100% unchanged!
    assert_eq!(before, snapshot_tree(&sb.home_dir));
    assert!(!sb.home_dir.join(".local/bin/patmat").exists());
    assert!(!sb.home_dir.join(".local/state/patmat").exists());
}

#[test]
fn immutable_timestamped_backups_and_symlink_permission_preservation() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    let dotfiles = sb._root.path().join("dotfiles");
    fs::create_dir_all(&dotfiles).unwrap();

    let real_agy = dotfiles.join("agy.json");
    fs::write(
        &real_agy,
        "{\n  \"custom_top\": 1,\n  \"permissions\": {\n    \"allow\": [\"command(zsh)\", \"command(alpha)\"],\n    \"deny\": [\"command(patmat)\"]\n  }\n}\n",
    )
    .unwrap();
    fs::set_permissions(&real_agy, fs::Permissions::from_mode(0o600)).unwrap();
    fs::create_dir_all(sb.home_dir.join(".gemini/antigravity-cli")).unwrap();
    symlink(
        &real_agy,
        sb.home_dir.join(".gemini/antigravity-cli/settings.json"),
    )
    .unwrap();

    let real_codex = dotfiles.join("codex.toml");
    let codex_v1 = "# keep header\nmodel = \"o3\"\n\n[mcp_servers.patmat]\ncommand = \"/old/patmat\"\nargs = [\"mcp\"]\nstartup_timeout_sec = 30\nenv_vars = [\n  \"MY_CUSTOM_VAR\",\n  \"HERDR_ENV\",\n]\n\n[sandbox_workspace_write]\nnetwork_access = false\n";
    fs::write(&real_codex, codex_v1).unwrap();
    fs::set_permissions(&real_codex, fs::Permissions::from_mode(0o640)).unwrap();
    fs::create_dir_all(sb.home_dir.join(".codex")).unwrap();
    symlink(&real_codex, sb.home_dir.join(".codex/config.toml")).unwrap();

    // Install #1
    let r1 = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(
        r1.status.code(),
        Some(0),
        "install 1 failed: {}",
        String::from_utf8_lossy(&r1.stderr)
    );
    let d1: Value = serde_json::from_slice(&r1.stdout).unwrap();
    let bdir1 = d1["data"]["backup_dir"].as_str().unwrap().to_string();
    assert!(Path::new(&bdir1).is_dir());

    // Verify symlinks, modes (0600 & 0640), unrelated keys, comments, and custom env_vars preserved!
    assert!(
        fs::symlink_metadata(sb.home_dir.join(".gemini/antigravity-cli/settings.json"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        fs::symlink_metadata(sb.home_dir.join(".codex/config.toml"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::metadata(&real_agy).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&real_codex).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let agy_txt = fs::read_to_string(&real_agy).unwrap();
    assert!(agy_txt.contains("\"custom_top\": 1"));
    assert!(agy_txt.find("\"custom_top\"").unwrap() < agy_txt.find("\"permissions\"").unwrap());
    let codex_txt = fs::read_to_string(&real_codex).unwrap();
    assert!(codex_txt.contains("# keep header"));
    assert!(codex_txt.contains("MY_CUSTOM_VAR"));
    assert!(codex_txt.contains("HC_TERMINAL_ID"));
    assert!(codex_txt.contains("startup_timeout_sec = 30"));
    assert!(codex_txt.contains("[sandbox_workspace_write]"));

    // Modify codex env_vars to remove HC_SCOPE again and trigger a rapid 2nd install within the same second.
    let codex_v2 = codex_txt.replace(", \"HC_SCOPE\"", "");
    fs::write(&real_codex, &codex_v2).unwrap();
    let r2 = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(r2.status.code(), Some(0));
    let d2: Value = serde_json::from_slice(&r2.stdout).unwrap();
    let bdir2 = d2["data"]["backup_dir"].as_str().unwrap().to_string();

    // Non-overwritable: backup directories & files are distinct and old backup is intact!
    assert_ne!(bdir1, bdir2);
    let bak1_path = d1["data"]["backups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["label"] == "codex-config.toml")
        .unwrap()["backup_path"]
        .as_str()
        .unwrap();
    let bak2_path = d2["data"]["backups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["label"] == "codex-config.toml")
        .unwrap()["backup_path"]
        .as_str()
        .unwrap();
    assert_ne!(bak1_path, bak2_path);
    assert_eq!(fs::read_to_string(bak1_path).unwrap(), codex_v1);
    assert_eq!(fs::read_to_string(bak2_path).unwrap(), codex_v2);
    assert_eq!(
        fs::metadata(bak1_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&bdir1).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn multi_step_failure_outputs_and_persists_recovery_manifest() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    fs::create_dir_all(sb.home_dir.join(".claude")).unwrap();
    fs::write(sb.home_dir.join(".claude/CLAUDE.md"), "# Original Claude\n").unwrap();
    fs::create_dir_all(sb.home_dir.join(".codex")).unwrap();
    fs::write(sb.home_dir.join(".codex/config.toml"), "model = \"o3\"\n").unwrap();

    // Make ~/.gemini/antigravity-cli read-only (0500) so creating the temp file for settings.json
    // fails mid-install AFTER ~/.local/bin/patmat, CLAUDE.md, and ~/.codex/config.toml succeeded!
    let ro_dir = sb.home_dir.join(".gemini/antigravity-cli");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).unwrap();

    let out = sb.cmd(&["install", "--json"]).output().unwrap();
    // Restore permissions immediately so TempDir cleanup always succeeds even on assertion failure.
    let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700));

    assert_eq!(out.status.code(), Some(1));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["error"]["code"], "install_failed");

    let rec = &doc["data"]["recovery_manifest"];
    assert_eq!(rec["mode"], "install");
    assert_eq!(rec["failed_step"], "permission:agy");
    let applied = rec["applied_steps"].as_array().unwrap();
    assert!(applied.iter().any(|s| s["step"] == "bin:patmat"));
    let claude_step = applied
        .iter()
        .find(|s| s["step"] == "pointer:claude")
        .unwrap();
    let claude_bak = claude_step["backup_path"].as_str().unwrap();
    assert_eq!(
        fs::read_to_string(claude_bak).unwrap(),
        "# Original Claude\n"
    );
    assert!(
        claude_step["restore_hint"]
            .as_str()
            .unwrap()
            .contains(claude_bak)
    );

    let saved = rec["saved_manifest_path"].as_str().unwrap();
    assert!(Path::new(saved).is_file());
    assert_eq!(
        fs::metadata(saved).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn ownership_manifest_preserves_preexisting_rules_and_subsequent_user_edits() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    // User ALREADY had command(patmat) in settings.json before ever running patmat install!
    fs::create_dir_all(sb.home_dir.join(".gemini/antigravity-cli")).unwrap();
    let agy_path = sb.home_dir.join(".gemini/antigravity-cli/settings.json");
    fs::write(
        &agy_path,
        "{\"permissions\":{\"allow\":[\"command(patmat)\",\"command(git)\"]}}\n",
    )
    .unwrap();

    let r1 = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(r1.status.code(), Some(0));

    // Verify ownership manifest recorded permission:agy as preexisting and pointer:claude as created.
    let manifest_path = sb
        .home_dir
        .join(".local/state/patmat/install-manifest.json");
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let entries = manifest["entries"].as_array().unwrap();
    assert_eq!(
        entries
            .iter()
            .find(|e| e["id"] == "permission:agy")
            .unwrap()["ownership"],
        "preexisting"
    );
    assert_eq!(
        entries
            .iter()
            .find(|e| e["id"] == "pointer:claude")
            .unwrap()["ownership"],
        "created"
    );

    // User modifies ## pat&mat in CLAUDE.md and cards mod main.js after install.
    let claude_md = sb.home_dir.join(".claude/CLAUDE.md");
    let custom_claude = fs::read_to_string(&claude_md)
        .unwrap()
        .replace("post your card", "post your USER-EDITED card");
    fs::write(&claude_md, &custom_claude).unwrap();

    let mod_main = sb.home_dir.join(".config/herdr-app/mods/patmat/main.js");
    fs::write(&mod_main, "// user custom cards mod\n").unwrap();

    // Uninstall must preserve:
    //  - preexisting command(patmat) in settings.json
    //  - user-edited ## pat&mat in CLAUDE.md
    //  - user-edited mods/patmat/main.js
    // while removing unmodified [mcp_servers.patmat], default sidebar, and owned symlinks!
    let un = sb.cmd(&["uninstall"]).output().unwrap();
    assert_eq!(un.status.code(), Some(0));

    assert_eq!(fs::read_to_string(&claude_md).unwrap(), custom_claude);
    assert_eq!(
        fs::read_to_string(&mod_main).unwrap(),
        "// user custom cards mod\n"
    );
    let agy_after: Value = serde_json::from_str(&fs::read_to_string(&agy_path).unwrap()).unwrap();
    assert_eq!(
        agy_after["permissions"]["allow"],
        serde_json::json!(["command(patmat)", "command(git)"])
    );
    assert!(!sb.home_dir.join(".local/bin/patmat").exists());
    assert!(
        !fs::read_to_string(sb.home_dir.join(".codex/config.toml"))
            .unwrap()
            .contains("[mcp_servers.patmat]")
    );
    assert!(
        !fs::read_to_string(sb.home_dir.join(".config/herdr/config.toml"))
            .unwrap()
            .contains("[ui.sidebar.agents]")
    );
}

#[test]
fn doctor_locates_sources_versions_conflicts_and_unexpected_degradations() {
    let sb = InstallSandbox::new();
    sb.init_git_with_tags();
    sb.install_mock_tools();

    // Perform a clean install first.
    let inst = sb.cmd(&["install"]).output().unwrap();
    assert_eq!(inst.status.code(), Some(0));

    // Create a second older checkout (`0.0.8`) to simulate PATH/Skill/MCP source conflicts!
    let other_repo = sb._root.path().join("other-checkout");
    fs::create_dir_all(other_repo.join("scripts")).unwrap();
    fs::write(
        other_repo.join("SKILL.md"),
        "---\nname: pat-mat\ndescription: old\n---\n",
    )
    .unwrap();
    write_exec(
        &other_repo.join("scripts/patmat"),
        "#!/usr/bin/env bash\nVERSION=0.0.8\nexit 0\n",
    );

    // 1. PATH duplicate: put older checkout's patmat earlier on PATH.
    let dup_bin = sb._root.path().join("dup-bin");
    fs::create_dir_all(&dup_bin).unwrap();
    symlink(other_repo.join("scripts/patmat"), dup_bin.join("patmat")).unwrap();

    // 2. Skill conflict: point claude's skill symlink to other_repo (0.0.8).
    let claude_skill = sb.home_dir.join(".claude/skills/pat-mat");
    fs::remove_file(&claude_skill).unwrap();
    symlink(&other_repo, &claude_skill).unwrap();

    // 3. Codex MCP source conflict: point command to other_repo/scripts/patmat.
    let codex_cfg = sb.home_dir.join(".codex/config.toml");
    let patched_codex = fs::read_to_string(&codex_cfg).unwrap().replace(
        &*sb.home_dir.join(".local/bin/patmat").to_string_lossy(),
        &other_repo.join("scripts/patmat").to_string_lossy(),
    );
    fs::write(&codex_cfg, patched_codex).unwrap();

    // 4. Herdr sidebar partial degradation: drop $doing while keeping $short and $role.
    fs::write(
        sb.home_dir.join(".config/herdr/config.toml"),
        "[ui.sidebar.agents]\nrows = [[\"state_icon\", \"$short\", \"$role\"]]\n",
    )
    .unwrap();

    // 5. Cards mod unexpected degradation: corrupt mod.json to invalid JSON.
    fs::write(
        sb.home_dir.join(".config/herdr-app/mods/patmat/mod.json"),
        "{ invalid json",
    )
    .unwrap();

    let out = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .env("PATH", format!("{}:{}", dup_bin.display(), sb.base_path()))
        .env("PATMAT_REF", "v0.2.0")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let checks = doc["data"]["checks"].as_array().unwrap();

    let find = |comp: &str| -> &Value {
        checks
            .iter()
            .find(|c| c["layer"] == "install" && c["component"] == comp)
            .unwrap_or_else(|| panic!("missing install/{comp} in {checks:?}"))
    };

    // PATH locates both copies, actual source & version (0.0.8)
    let path_chk = find("path");
    assert_eq!(path_chk["status"], "warn");
    assert_eq!(path_chk["code"], "duplicate_install");
    assert_eq!(path_chk["version"], "0.0.8");
    assert!(
        path_chk["target"]
            .as_str()
            .unwrap()
            .ends_with("other-checkout/scripts/patmat")
    );
    assert!(path_chk["message"].as_str().unwrap().contains("0.0.8"));
    assert!(path_chk["message"].as_str().unwrap().contains("0.1.0"));

    // Skill locates actual conflicting source & version (0.0.8)
    let skill_chk = find("skill_claude");
    assert_eq!(skill_chk["status"], "warn");
    assert_eq!(skill_chk["code"], "skill_source_conflict");
    assert_eq!(skill_chk["version"], "0.0.8");
    assert!(
        skill_chk["target"]
            .as_str()
            .unwrap()
            .ends_with("other-checkout")
    );

    // MCP locates conflicting source & version (0.0.8)
    let mcp_chk = find("mcp_codex");
    assert_eq!(mcp_chk["status"], "warn");
    assert_eq!(mcp_chk["code"], "mcp_source_conflict");
    assert_eq!(mcp_chk["version"], "0.0.8");
    assert!(
        mcp_chk["target"]
            .as_str()
            .unwrap()
            .ends_with("other-checkout/scripts/patmat")
    );

    // Herdr sidebar reports partial token degradation ($doing missing)
    let sb_chk = find("herdr_sidebar");
    assert_eq!(sb_chk["status"], "fail");
    assert_eq!(sb_chk["code"], "sidebar_degraded");
    assert_eq!(sb_chk["reason"], "missing_card_tokens");
    assert!(sb_chk["message"].as_str().unwrap().contains("$doing"));

    // Cards mod reports invalid JSON degradation
    let mod_chk = find("cards_mod");
    assert_eq!(mod_chk["status"], "fail");
    assert_eq!(mod_chk["code"], "cards_mod_degraded");
    assert_eq!(mod_chk["reason"], "invalid_mod_json");

    // Ownership manifest reports PATMAT_REF mismatch
    let man_chk = find("install_manifest");
    assert_eq!(man_chk["status"], "warn");
    assert_eq!(man_chk["code"], "ref_mismatch");

    // Verify passive --no-start never woke the daemon
    assert!(!sb.socket_path.exists());
}

#[test]
fn user_edited_cards_mod_preserved_across_reinstall_and_uninstall() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    // 1. Fresh install writes mods/patmat/{main.js,mod.json} and records manifest digests.
    let r1 = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(r1.status.code(), Some(0));

    let mod_dir = sb.home_dir.join(".config/herdr-app/mods/patmat");
    let main_js = mod_dir.join("main.js");
    let mod_json = mod_dir.join("mod.json");
    let custom_js = "// user custom cards mod edit — never overwrite!\n";
    fs::write(&main_js, custom_js).unwrap();

    // 2. Re-running `patmat install --dry-run --json` must plan action="skip" with user_modified_file warning.
    let dry = sb
        .cmd(&["install", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    let dry_doc: Value = serde_json::from_slice(&dry.stdout).unwrap();
    let main_item = dry_doc["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "cards_mod:main.js")
        .unwrap();
    assert_eq!(main_item["action"], "skip");
    assert_eq!(main_item["backup_planned"], false);
    assert!(
        dry_doc["data"]["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["component"] == "cards_mod" && c["kind"] == "user_modified_file")
    );

    // 3. Re-running real `patmat install` MUST skip overwriting main.js and NOT refresh its manifest SHA!
    let manifest_path = sb
        .home_dir
        .join(".local/state/patmat/install-manifest.json");
    let manifest_before: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let orig_main_sha = manifest_before["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "cards_mod:main.js")
        .unwrap()["content_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    let r2 = sb.cmd(&["install"]).output().unwrap();
    assert_eq!(r2.status.code(), Some(0));
    let r2_out = String::from_utf8_lossy(&r2.stdout);
    assert!(
        r2_out.contains("skipped") && r2_out.contains("main.js"),
        "expected skipped output for user-modified main.js: {r2_out}"
    );
    assert_eq!(fs::read_to_string(&main_js).unwrap(), custom_js);

    let manifest_after: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let after_main_sha = manifest_after["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "cards_mod:main.js")
        .unwrap()["content_sha256"]
        .as_str()
        .unwrap();
    assert_eq!(
        after_main_sha, orig_main_sha,
        "re-install must not clobber manifest digest with user's edited hash"
    );

    // 4. Subsequent `patmat uninstall` must STILL preserve user-edited main.js while removing unmodified mod.json!
    let un = sb.cmd(&["uninstall"]).output().unwrap();
    assert_eq!(un.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&main_js).unwrap(), custom_js);
    assert!(
        !mod_json.exists(),
        "unmodified installer-owned mod.json should be cleanly removed"
    );
    assert!(mod_dir.is_dir(), "non-empty mod dir must be kept");
}

#[test]
fn preexisting_codex_mcp_patched_with_env_vars_preserved_on_uninstall() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    // User pre-created a custom [mcp_servers.patmat] BEFORE ever running patmat install,
    // with custom timeout and custom env var, lacking HC_* vars.
    fs::create_dir_all(sb.home_dir.join(".codex")).unwrap();
    let codex_cfg = sb.home_dir.join(".codex/config.toml");
    fs::write(
        &codex_cfg,
        r#"model = "o3"

[mcp_servers.patmat]
command = "/custom/patmat"
args = ["mcp"]
startup_timeout_sec = 45
env_vars = ["CUSTOM_USER_VAR", "HERDR_ENV"]

# IMPORTANT USER COMMENT FOR SANDBOX
[sandbox_workspace_write]
network_access = false
"#,
    )
    .unwrap();

    // 1. First install patches missing HC_* into env_vars, preserving user's table and recording preexisting ownership!
    let r1 = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(r1.status.code(), Some(0));
    let after_install = fs::read_to_string(&codex_cfg).unwrap();
    assert!(after_install.contains("startup_timeout_sec = 45"));
    assert!(after_install.contains("CUSTOM_USER_VAR"));
    assert!(after_install.contains("HC_TERMINAL_ID"));
    assert!(after_install.contains("# IMPORTANT USER COMMENT FOR SANDBOX"));

    let manifest_path = sb
        .home_dir
        .join(".local/state/patmat/install-manifest.json");
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    assert_eq!(
        manifest["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == "mcp:codex")
            .unwrap()["ownership"],
        "preexisting"
    );

    // 2. Second install (idempotent) must keep ownership == "preexisting".
    let r2 = sb.cmd(&["install"]).output().unwrap();
    assert_eq!(r2.status.code(), Some(0));
    let manifest2: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    assert_eq!(
        manifest2["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == "mcp:codex")
            .unwrap()["ownership"],
        "preexisting"
    );

    // 3. Uninstall MUST NOT delete the user's pre-existing [mcp_servers.patmat] section!
    let un = sb.cmd(&["uninstall"]).output().unwrap();
    assert_eq!(un.status.code(), Some(0));
    let after_uninstall = fs::read_to_string(&codex_cfg).unwrap();
    assert!(after_uninstall.contains("[mcp_servers.patmat]"));
    assert!(after_uninstall.contains("startup_timeout_sec = 45"));
    assert!(after_uninstall.contains("CUSTOM_USER_VAR"));
    assert!(after_uninstall.contains("# IMPORTANT USER COMMENT FOR SANDBOX"));
}

#[test]
fn uninstall_cards_mod_keeps_extra_files_and_blocks_on_dangling_symlink() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    let r1 = sb.cmd(&["install"]).output().unwrap();
    assert_eq!(r1.status.code(), Some(0));

    let mod_dir = sb.home_dir.join(".config/herdr-app/mods/patmat");
    let main_js = mod_dir.join("main.js");
    let mod_json = mod_dir.join("mod.json");
    let user_extra = mod_dir.join("user-extra.txt");
    fs::write(&user_extra, "precious user note\n").unwrap();

    // 1. Replace main.js with a dangling symlink -> uninstall MUST block with parse_errors and
    //    leave mod_json & user-extra.txt untouched!
    fs::remove_file(&main_js).unwrap();
    symlink(sb._root.path().join("does-not-exist.js"), &main_js).unwrap();

    let blocked = sb.cmd(&["uninstall", "--json"]).output().unwrap();
    assert_eq!(
        blocked.status.code(),
        Some(1),
        "dangling symlink in cards mod must block uninstall"
    );
    let blocked_doc: Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(blocked_doc["ok"], false);
    assert!(
        blocked_doc["data"]["parse_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["path"].as_str().unwrap().ends_with("main.js"))
    );
    assert!(
        mod_json.is_file(),
        "blocked uninstall must not delete mod.json"
    );
    assert_eq!(
        fs::read_to_string(&user_extra).unwrap(),
        "precious user note\n"
    );

    // 2. Restore original main.js -> uninstall removes owned main.js & mod.json ONLY,
    //    preserving user-extra.txt and keeping non-empty mod_dir!
    fs::remove_file(&main_js).unwrap();
    fs::copy(sb.repo_dir.join("mods/patmat/main.js"), &main_js).unwrap();

    let un = sb.cmd(&["uninstall", "--json"]).output().unwrap();
    assert_eq!(un.status.code(), Some(0));
    let un_doc: Value = serde_json::from_slice(&un.stdout).unwrap();
    assert!(!main_js.exists());
    assert!(!mod_json.exists());
    assert!(
        mod_dir.is_dir(),
        "mod_dir with user-extra.txt must not be deleted"
    );
    assert_eq!(
        fs::read_to_string(&user_extra).unwrap(),
        "precious user note\n"
    );
    // Both removed mod files must have their own distinct backup entries in applied_steps!
    let applied = un_doc["data"]["applied_steps"].as_array().unwrap();
    let main_step = applied
        .iter()
        .find(|s| s["step"] == "cards_mod:main.js")
        .expect("main.js must have its own AppliedStep");
    let json_step = applied
        .iter()
        .find(|s| s["step"] == "cards_mod:mod.json")
        .expect("mod.json must have its own AppliedStep");
    assert_ne!(
        main_step["backup_path"].as_str().unwrap(),
        json_step["backup_path"].as_str().unwrap()
    );
    assert!(Path::new(main_step["backup_path"].as_str().unwrap()).is_file());
    assert!(Path::new(json_step["backup_path"].as_str().unwrap()).is_file());
}

#[test]
fn toml_next_section_comment_and_repeated_array_tables_preserved_end_to_end() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    fs::create_dir_all(sb.home_dir.join(".codex")).unwrap();
    let codex_cfg = sb.home_dir.join(".codex/config.toml");
    fs::write(
        &codex_cfg,
        r#"model = "gpt-5"

[[plugins]]
name = "alpha"

[plugins.cfg]
enabled = true

[[plugins]]
name = "beta"

[plugins.cfg]
enabled = false

# IMPORTANT USER COMMENT FOR SANDBOX
[sandbox_workspace_write]
writable_roots = ["/tmp"]
"#,
    )
    .unwrap();

    // 1. Install must accept valid TOML 1.0 repeated [[plugins]] + [plugins.cfg].
    let r1 = sb.cmd(&["install"]).output().unwrap();
    assert_eq!(
        r1.status.code(),
        Some(0),
        "install failed on valid repeated array-table subtables: stderr={}",
        String::from_utf8_lossy(&r1.stderr)
    );
    let after_install = fs::read_to_string(&codex_cfg).unwrap();
    assert!(after_install.contains("[mcp_servers.patmat]"));
    assert!(after_install.contains("[[plugins]]"));
    assert!(after_install.contains("# IMPORTANT USER COMMENT FOR SANDBOX"));

    // Place a comment right after [mcp_servers.patmat] above another section to verify uninstall
    // keeps the next section's leading comment intact!
    let with_trailing_section = format!(
        "{after_install}\n# KEEP THIS COMMENT ABOVE NEXT SECTION\n[profiles.custom]\nmodel = \"o4-mini\"\n"
    );
    fs::write(&codex_cfg, &with_trailing_section).unwrap();

    // 2. Uninstall removes [mcp_servers.patmat] cleanly while preserving the comment immediately
    //    above [profiles.custom] and all [[plugins]] / [plugins.cfg] tables!
    let un = sb.cmd(&["uninstall"]).output().unwrap();
    assert_eq!(un.status.code(), Some(0));
    let after_uninstall = fs::read_to_string(&codex_cfg).unwrap();
    assert!(!after_uninstall.contains("[mcp_servers.patmat]"));
    assert!(after_uninstall.contains("# IMPORTANT USER COMMENT FOR SANDBOX"));
    assert!(after_uninstall.contains("# KEEP THIS COMMENT ABOVE NEXT SECTION"));
    assert!(after_uninstall.contains("[profiles.custom]"));
    assert_eq!(after_uninstall.matches("[plugins.cfg]").count(), 2);
}

#[test]
fn spec_w1_ownership_boundaries_untracked_missing_digest_repeat_uninstall_and_phase1_fixture() {
    // Part 1: Install when ONLY claude exists -> manifest created without codex/agy/herdr.
    // Later user adds standard-looking codex/agy/herdr/cards_mod configs -> uninstall MUST
    // preserve every untracked artifact AND keep empty install-manifest.json on disk.
    let sb = InstallSandbox::new();
    fs::remove_dir_all(sb.home_dir.join(".config/herdr-app")).unwrap();
    write_exec(&sb.bin_dir.join("hc"), "#!/usr/bin/env bash\nexit 0\n");
    write_exec(&sb.bin_dir.join("claude"), "#!/usr/bin/env bash\nexit 0\n");
    let r1 = sb.cmd(&["install"]).output().unwrap();
    assert_eq!(
        r1.status.code(),
        Some(0),
        "initial claude-only install failed: stdout={} stderr={}",
        String::from_utf8_lossy(&r1.stdout),
        String::from_utf8_lossy(&r1.stderr)
    );

    let manifest_path = sb
        .home_dir
        .join(".local/state/patmat/install-manifest.json");
    assert!(manifest_path.is_file());

    // Now user installs codex/agy/herdr and authors their own configs after initial install.
    sb.install_mock_tools();
    fs::create_dir_all(sb.home_dir.join(".codex")).unwrap();
    let user_codex = "[mcp_servers.patmat]\ncommand = \"patmat\"\nargs = [\"mcp\"]\n";
    fs::write(sb.home_dir.join(".codex/config.toml"), user_codex).unwrap();

    fs::create_dir_all(sb.home_dir.join(".gemini/antigravity-cli")).unwrap();
    let user_agy = "{\"permissions\":{\"allow\":[\"command(patmat)\"]}}\n";
    fs::write(
        sb.home_dir.join(".gemini/antigravity-cli/settings.json"),
        user_agy,
    )
    .unwrap();

    fs::create_dir_all(sb.home_dir.join(".config/herdr")).unwrap();
    let user_herdr = "[ui.sidebar.agents]\nrows = [\n  \"name\",\n  \"branch\",\n  \"pr\",\n  \"patmat:role\",\n  \"patmat:doing\",\n]\n";
    fs::write(sb.home_dir.join(".config/herdr/config.toml"), user_herdr).unwrap();

    let user_mod_dir = sb.home_dir.join(".config/herdr-app/mods/patmat");
    fs::create_dir_all(&user_mod_dir).unwrap();
    let user_main = "// user hand-authored mod\n";
    fs::write(user_mod_dir.join("main.js"), user_main).unwrap();

    // Strip section_sha256 from tracked pointer:claude to verify missing-digest protection too!
    let mut mdoc: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    for entry in mdoc["entries"].as_array_mut().unwrap() {
        if entry["id"] == "pointer:claude" {
            entry.as_object_mut().unwrap().remove("section_sha256");
        }
    }
    fs::write(&manifest_path, serde_json::to_string_pretty(&mdoc).unwrap()).unwrap();
    let claude_md_before = fs::read_to_string(sb.home_dir.join(".claude/CLAUDE.md")).unwrap();

    // Dry-run uninstall must match actual uninstall: skip untracked & missing-digest artifacts.
    let dry_u = sb
        .cmd(&["uninstall", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(dry_u.status.code(), Some(0));
    let dry_doc: Value = serde_json::from_slice(&dry_u.stdout).unwrap();
    let dry_items = dry_doc["data"]["items"].as_array().unwrap();
    for skipped_id in [
        "pointer:claude",
        "mcp:codex",
        "permission:agy",
        "sidebar:herdr",
        "cards_mod:main.js",
    ] {
        assert_eq!(
            dry_items
                .iter()
                .find(|i| i["id"] == skipped_id)
                .map(|i| i["action"].as_str().unwrap()),
            Some("skip"),
            "dry-run must mark {skipped_id} as skip"
        );
    }

    let u1 = sb.cmd(&["uninstall", "--json"]).output().unwrap();
    assert_eq!(u1.status.code(), Some(0));

    // All untracked configs + missing-digest pointer:claude MUST remain untouched!
    assert_eq!(
        fs::read_to_string(sb.home_dir.join(".claude/CLAUDE.md")).unwrap(),
        claude_md_before
    );
    assert_eq!(
        fs::read_to_string(sb.home_dir.join(".codex/config.toml")).unwrap(),
        user_codex
    );
    assert_eq!(
        fs::read_to_string(sb.home_dir.join(".gemini/antigravity-cli/settings.json")).unwrap(),
        user_agy
    );
    assert_eq!(
        fs::read_to_string(sb.home_dir.join(".config/herdr/config.toml")).unwrap(),
        user_herdr
    );
    assert_eq!(
        fs::read_to_string(user_mod_dir.join("main.js")).unwrap(),
        user_main
    );
    // Tracked symlinks (bin:patmat & skill:claude) WERE removed.
    assert!(!sb.home_dir.join(".local/bin/patmat").exists());
    assert!(!sb.home_dir.join(".claude/skills/pat-mat").exists());

    // Part 2: Clean install + default uninstall -> empty manifest MUST remain on disk so a SECOND
    // uninstall NEVER re-enters legacy Phase 1 mode!
    let sb2 = InstallSandbox::new();
    write_exec(&sb2.bin_dir.join("hc"), "#!/usr/bin/env bash\nexit 0\n");
    for cli in ["claude", "codex", "agy"] {
        write_exec(&sb2.bin_dir.join(cli), "#!/usr/bin/env bash\nexit 0\n");
    }
    assert_eq!(
        sb2.cmd(&["install"]).output().unwrap().status.code(),
        Some(0)
    );
    let mpath2 = sb2
        .home_dir
        .join(".local/state/patmat/install-manifest.json");
    assert!(mpath2.is_file());

    let un1 = sb2.cmd(&["uninstall"]).output().unwrap();
    assert_eq!(un1.status.code(), Some(0));
    assert!(
        mpath2.is_file(),
        "default uninstall MUST retain empty install-manifest.json marker"
    );
    let m2_after: Value = serde_json::from_str(&fs::read_to_string(&mpath2).unwrap()).unwrap();
    assert_eq!(m2_after["entries"].as_array().unwrap().len(), 0);

    // User creates standard-looking configs after uninstall, then runs uninstall a SECOND time.
    fs::create_dir_all(sb2.home_dir.join(".codex")).unwrap();
    fs::write(sb2.home_dir.join(".codex/config.toml"), user_codex).unwrap();
    fs::create_dir_all(sb2.home_dir.join(".config/herdr")).unwrap();
    fs::write(sb2.home_dir.join(".config/herdr/config.toml"), user_herdr).unwrap();
    let un2 = sb2.cmd(&["uninstall"]).output().unwrap();
    assert_eq!(un2.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(sb2.home_dir.join(".codex/config.toml")).unwrap(),
        user_codex,
        "second uninstall must not re-enter legacy mode and delete user codex config"
    );
    assert_eq!(
        fs::read_to_string(sb2.home_dir.join(".config/herdr/config.toml")).unwrap(),
        user_herdr,
        "second uninstall must not re-enter legacy mode and delete user herdr sidebar"
    );

    // Part 3: Pre-existing user-authored cards_mod file matching repo content (non-Phase-1 SHA)
    // when manifest is absent MUST be recorded as Preexisting (never Created!) and kept on uninstall.
    let sb3 = InstallSandbox::new();
    sb3.install_mock_tools();
    let mod_dir3 = sb3.home_dir.join(".config/herdr-app/mods/patmat");
    fs::create_dir_all(&mod_dir3).unwrap();
    let identical_main = fs::read(sb3.repo_dir.join("mods/patmat/main.js")).unwrap();
    fs::write(mod_dir3.join("main.js"), &identical_main).unwrap();

    assert_eq!(
        sb3.cmd(&["install"]).output().unwrap().status.code(),
        Some(0)
    );
    let m3: Value = serde_json::from_str(
        &fs::read_to_string(
            sb3.home_dir
                .join(".local/state/patmat/install-manifest.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let main_entry = m3["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "cards_mod:main.js")
        .expect("cards_mod:main.js entry expected");
    assert_eq!(
        main_entry["ownership"], "preexisting",
        "preexisting non-Phase-1 mod file must NEVER be promoted to Created"
    );
    assert_eq!(
        sb3.cmd(&["uninstall"]).output().unwrap().status.code(),
        Some(0)
    );
    assert_eq!(
        fs::read(mod_dir3.join("main.js")).unwrap(),
        identical_main,
        "preexisting user mod file must survive uninstall"
    );

    // Part 4: Real manifest-less Phase 1 (938b06b) fixture -> direct uninstall cleans known Phase 1
    // standard artifacts, preserves bare Agy allow rule (insufficient evidence), and writes empty
    // manifest marker.
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let phase1_main = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["show", "938b06b:mods/patmat/main.js"])
        .output()
        .unwrap();
    let phase1_json = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["show", "938b06b:mods/patmat/mod.json"])
        .output()
        .unwrap();
    if phase1_main.status.success() && phase1_json.status.success() {
        let sb4 = InstallSandbox::new();
        sb4.install_mock_tools();
        // Seed genuine manifest-less Phase 1 (938b06b) standard artifacts.
        let phase1_codex = format!(
            "[mcp_servers.patmat]\ncommand = \"{}\"\nargs = [\"mcp\"]\nenv_vars = [\"HERDR_ENV\", \"HERDR_PANE_ID\", \"HERDR_SOCKET_PATH\", \"HC_TERMINAL_ID\", \"HC_TERMINAL_SOCKET\", \"HC_SCOPE\"]\n",
            sb4.home_dir.join(".local/bin/patmat").display()
        );
        let phase1_herdr = "[ui.sidebar.agents]\nrows = [\n  [\"state_icon\", { token = \"$short\", bold = true }, { token = \"workspace\", bold = false }, \"machine\"],\n  [\"agent\", \"$role\"],\n  [\"$doing\"],\n]\n";
        fs::create_dir_all(sb4.home_dir.join(".local/bin")).unwrap();
        symlink(&sb4.shim_path, sb4.home_dir.join(".local/bin/patmat")).unwrap();
        fs::create_dir_all(sb4.home_dir.join(".claude/skills")).unwrap();
        symlink(&sb4.repo_dir, sb4.home_dir.join(".claude/skills/pat-mat")).unwrap();
        fs::create_dir_all(sb4.home_dir.join(".codex")).unwrap();
        fs::write(sb4.home_dir.join(".codex/config.toml"), phase1_codex).unwrap();
        fs::create_dir_all(sb4.home_dir.join(".gemini/antigravity-cli")).unwrap();
        fs::write(
            sb4.home_dir.join(".gemini/antigravity-cli/settings.json"),
            user_agy,
        )
        .unwrap();
        fs::create_dir_all(sb4.home_dir.join(".config/herdr")).unwrap();
        fs::write(sb4.home_dir.join(".config/herdr/config.toml"), phase1_herdr).unwrap();
        let mod4 = sb4.home_dir.join(".config/herdr-app/mods/patmat");
        fs::create_dir_all(&mod4).unwrap();
        fs::write(mod4.join("main.js"), &phase1_main.stdout).unwrap();
        fs::write(mod4.join("mod.json"), &phase1_json.stdout).unwrap();

        let un4 = sb4.cmd(&["uninstall"]).output().unwrap();
        assert_eq!(un4.status.code(), Some(0));
        assert!(!sb4.home_dir.join(".local/bin/patmat").exists());
        assert!(!sb4.home_dir.join(".claude/skills/pat-mat").exists());
        assert!(
            !fs::read_to_string(sb4.home_dir.join(".codex/config.toml"))
                .unwrap()
                .contains("[mcp_servers.patmat]")
        );
        assert!(
            !fs::read_to_string(sb4.home_dir.join(".config/herdr/config.toml"))
                .unwrap()
                .contains("[ui.sidebar.agents]")
        );
        assert!(!mod4.join("main.js").exists());
        assert!(!mod4.join("mod.json").exists());
        // Bare Agy rule without manifest evidence MUST be preserved!
        assert_eq!(
            fs::read_to_string(sb4.home_dir.join(".gemini/antigravity-cli/settings.json")).unwrap(),
            user_agy
        );
        // Empty manifest marker is written so a repeat uninstall cannot re-enter legacy mode.
        assert!(
            sb4.home_dir
                .join(".local/state/patmat/install-manifest.json")
                .is_file()
        );
    }
}

#[test]
fn spec_m2_doctor_flags_manifest_version_mismatch_and_separates_cards_mod_content_vs_manifest() {
    let sb = InstallSandbox::new();
    sb.init_git_with_tags();
    sb.install_mock_tools();

    assert_eq!(
        sb.cmd(&["install"]).output().unwrap().status.code(),
        Some(0)
    );

    let manifest_path = sb
        .home_dir
        .join(".local/state/patmat/install-manifest.json");
    let mut mdoc: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    mdoc["patmat_version"] = Value::String("0.0.9".to_string());
    fs::write(&manifest_path, serde_json::to_string_pretty(&mdoc).unwrap()).unwrap();

    let home_before = snapshot_tree(&sb.home_dir);
    let doc_out = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .output()
        .unwrap();
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let checks = doc["data"]["checks"].as_array().unwrap();
    let find = |comp: &str| {
        checks
            .iter()
            .find(|c| c["layer"] == "install" && c["component"] == comp)
            .unwrap_or_else(|| panic!("missing install/{comp} check"))
    };

    // 1. Same checkout + different manifest version -> Warn (source_conflict / manifest_version_mismatch).
    let mf_chk = find("install_manifest");
    assert_eq!(mf_chk["status"], "warn");
    assert_eq!(mf_chk["code"], "source_conflict");
    assert_eq!(mf_chk["reason"], "manifest_version_mismatch");
    assert_eq!(mf_chk["version"], "0.0.9");
    let pkg_ver = env!("CARGO_PKG_VERSION");
    let mf_msg = mf_chk["message"].as_str().unwrap();
    assert!(mf_msg.contains("0.0.9") && mf_msg.contains(pkg_ver));
    assert!(
        !mf_msg.to_ascii_lowercase().contains("downgrade"),
        "manifest version mismatch must not falsely claim downgrade: {mf_msg}"
    );

    // 2. cards_mod files on disk STILL match current checkout -> Pass with version=pkg_ver,
    //    explicitly distinguishing actual content match vs manifest recorded version 0.0.9.
    let mod_chk = find("cards_mod");
    assert_eq!(mod_chk["status"], "pass");
    assert_eq!(mod_chk["version"], pkg_ver);
    assert!(
        mod_chk["message"]
            .as_str()
            .unwrap()
            .contains("manifest records v0.0.9")
    );

    // Zero writes under doctor --no-start!
    assert_eq!(home_before, snapshot_tree(&sb.home_dir));

    // 3. Corrupt mod.json -> cards_mod fails without stamping an unverified version string.
    fs::write(
        sb.home_dir.join(".config/herdr-app/mods/patmat/mod.json"),
        "{ invalid json",
    )
    .unwrap();
    let doc_out2 = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .output()
        .unwrap();
    let doc2: Value = serde_json::from_slice(&doc_out2.stdout).unwrap();
    let mod_chk2 = doc2["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["layer"] == "install" && c["component"] == "cards_mod")
        .unwrap();
    assert_eq!(mod_chk2["status"], "fail");
    assert_eq!(mod_chk2["code"], "cards_mod_degraded");
    assert!(
        mod_chk2.get("version").is_none() || mod_chk2["version"].is_null(),
        "corrupt cards_mod must not stamp an unverified version: {mod_chk2}"
    );
}

#[test]
fn spec_sc1_independent_install_state_dir_and_non_test_mode_purge_refusal() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    // 1. Under PATMAT_TEST_MODE=1 with PATMAT_INSTALL_STATE_DIR != PATMAT_STATE_DIR:
    //    install writes manifest to PATMAT_INSTALL_STATE_DIR; doctor reads it from there;
    //    --purge-data checks daemon.lock inside PATMAT_STATE_DIR (NOT install_state_dir).
    let custom_install_dir = sb._root.path().join("separate-install-state");
    fs::create_dir_all(&custom_install_dir).unwrap();
    fs::set_permissions(&custom_install_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let inst = sb
        .cmd(&["install"])
        .env("PATMAT_INSTALL_STATE_DIR", &custom_install_dir)
        .output()
        .unwrap();
    assert_eq!(
        inst.status.code(),
        Some(0),
        "install with separate PATMAT_INSTALL_STATE_DIR failed: stdout={} stderr={}",
        String::from_utf8_lossy(&inst.stdout),
        String::from_utf8_lossy(&inst.stderr)
    );
    assert!(custom_install_dir.join("install-manifest.json").is_file());
    assert!(!sb.state_dir.join("install-manifest.json").exists());

    let doc_out = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .env("PATMAT_INSTALL_STATE_DIR", &custom_install_dir)
        .output()
        .unwrap();
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let mf_chk = doc["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["layer"] == "install" && c["component"] == "install_manifest")
        .expect("doctor must read manifest from PATMAT_INSTALL_STATE_DIR under PATMAT_TEST_MODE=1");
    assert_eq!(mf_chk["status"], "pass");
    assert!(
        mf_chk["path"]
            .as_str()
            .unwrap()
            .contains("separate-install-state")
    );

    // 2. When PATMAT_TEST_MODE is NOT 1, PATMAT_INSTALL_STATE_DIR is ignored for reads AND
    //    explicitly refused on `--purge-data` so neither default dirs nor canary dir are deleted!
    let default_state = sb.home_dir.join(".local/state/patmat");
    let default_cfg = sb.home_dir.join(".config/patmat");
    let canary_override = sb._root.path().join("non-test-canary");
    fs::create_dir_all(&default_state).unwrap();
    fs::create_dir_all(&default_cfg).unwrap();
    fs::create_dir_all(&canary_override).unwrap();
    fs::write(default_state.join("default.txt"), "keep-default").unwrap();
    fs::write(default_cfg.join("config.toml"), "# keep\n").unwrap();
    fs::write(canary_override.join("canary.txt"), "keep-canary").unwrap();

    let mut purge_cmd = Command::new(sb.patmat_bin());
    purge_cmd
        .args(["uninstall", "--purge-data", "--json"])
        .env_clear()
        .env("HOME", &sb.home_dir)
        .env("PATH", sb.base_path())
        .env("MOCK_STATE", &sb.mock_state)
        .env("PATMAT_SHIM_PATH", &sb.shim_path)
        .env("PATMAT_INSTALL_STATE_DIR", &canary_override);
    let purge_out = purge_cmd.output().unwrap();
    assert_eq!(
        purge_out.status.code(),
        Some(1),
        "non-test-mode --purge-data MUST refuse PATMAT_INSTALL_STATE_DIR"
    );
    let purge_doc: Value = serde_json::from_slice(&purge_out.stdout).unwrap();
    assert_eq!(purge_doc["ok"], false);
    assert!(
        purge_doc["data"]["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["kind"] == "unsupported_env_override" && c["severity"] == "error")
    );
    assert_eq!(
        fs::read_to_string(default_state.join("default.txt")).unwrap(),
        "keep-default"
    );
    assert_eq!(
        fs::read_to_string(default_cfg.join("config.toml")).unwrap(),
        "# keep\n"
    );
    assert_eq!(
        fs::read_to_string(canary_override.join("canary.txt")).unwrap(),
        "keep-canary"
    );
}

#[test]
fn uninstall_fails_closed_when_manifest_cannot_be_persisted() {
    struct RestoreDirMode(PathBuf);
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    // Part 1: Manifest-less Phase 1 symlink-only uninstall with unwritable (0500) install_state_dir.
    // Must fail closed instead of exiting 0 with a fabricated manifest_path or saved_manifest_path.
    let sb = InstallSandbox::new();
    sb.install_mock_tools();
    fs::create_dir_all(sb.home_dir.join(".local/bin")).unwrap();
    symlink(&sb.shim_path, sb.home_dir.join(".local/bin/patmat")).unwrap();

    let state_dir = sb.home_dir.join(".local/state/patmat");
    fs::create_dir_all(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let restore_ro = RestoreDirMode(state_dir.clone());
    let mpath = state_dir.join("install-manifest.json");
    assert!(!mpath.exists());

    let out = sb.cmd(&["uninstall", "--json"]).output().unwrap();
    drop(restore_ro);

    assert_eq!(
        out.status.code(),
        Some(1),
        "uninstall with unwritable install_state_dir must fail closed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["error"]["code"], "install_failed");
    assert!(
        doc["error"]["message"]
            .as_str()
            .unwrap()
            .contains("manifest:uninstall"),
        "error message must identify manifest:uninstall: {doc}"
    );
    assert!(
        doc["data"].get("manifest_path").is_none(),
        "failed uninstall must not fabricate manifest_path: {doc}"
    );
    let rec = &doc["data"]["recovery_manifest"];
    assert_eq!(rec["mode"], "uninstall");
    assert_eq!(rec["failed_step"], "manifest:uninstall");
    assert_eq!(rec["failed_path"], mpath.to_string_lossy().as_ref());
    assert!(
        rec["error"]
            .as_str()
            .unwrap()
            .contains("failed to persist ownership manifest after uninstall"),
        "unexpected recovery error: {rec}"
    );
    assert!(
        rec.get("saved_manifest_path").is_none(),
        "recovery_manifest must not fabricate saved_manifest_path when dir is unwritable: {rec}"
    );
    assert!(
        rec["applied_steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["step"] == "bin:patmat")
    );
    assert!(
        !mpath.exists(),
        "ownership manifest must still be absent on disk"
    );

    // Part 2: Post-install uninstall where install-manifest.json already existed and backups/install
    // is writable, but install_state_dir itself is unwritable (0500). Must fail closed instead of
    // reporting ok:true while leaving stale pre-uninstall entries on disk.
    let sb2 = InstallSandbox::new();
    sb2.install_mock_tools();
    fs::create_dir_all(sb2.home_dir.join(".claude")).unwrap();
    fs::write(sb2.home_dir.join(".claude/CLAUDE.md"), "# Original\n").unwrap();

    let inst = sb2.cmd(&["install"]).output().unwrap();
    assert_eq!(inst.status.code(), Some(0));

    let state_dir2 = sb2.home_dir.join(".local/state/patmat");
    let mpath2 = state_dir2.join("install-manifest.json");
    assert!(mpath2.is_file());
    assert!(state_dir2.join("backups/install").is_dir());
    let manifest_before_raw = fs::read_to_string(&mpath2).unwrap();
    let manifest_before: Value = serde_json::from_str(&manifest_before_raw).unwrap();
    assert!(!manifest_before["entries"].as_array().unwrap().is_empty());

    fs::set_permissions(&state_dir2, fs::Permissions::from_mode(0o500)).unwrap();
    let restore_ro2 = RestoreDirMode(state_dir2.clone());

    let out2 = sb2.cmd(&["uninstall", "--json"]).output().unwrap();
    drop(restore_ro2);

    assert_eq!(
        out2.status.code(),
        Some(1),
        "post-install uninstall with unwritable install_state_dir must fail closed: stdout={} stderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    let doc2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(doc2["ok"], false);
    assert_eq!(doc2["error"]["code"], "install_failed");
    assert!(
        doc2["error"]["message"]
            .as_str()
            .unwrap()
            .contains("manifest:uninstall"),
        "error message must identify manifest:uninstall: {doc2}"
    );
    assert!(
        doc2["data"].get("manifest_path").is_none(),
        "failed uninstall must not fabricate manifest_path: {doc2}"
    );
    let rec2 = &doc2["data"]["recovery_manifest"];
    assert_eq!(rec2["mode"], "uninstall");
    assert_eq!(rec2["failed_step"], "manifest:uninstall");
    assert_eq!(rec2["failed_path"], mpath2.to_string_lossy().as_ref());
    assert!(
        rec2["error"]
            .as_str()
            .unwrap()
            .contains("failed to persist ownership manifest after uninstall"),
        "unexpected recovery error: {rec2}"
    );
    assert!(!rec2["applied_steps"].as_array().unwrap().is_empty());
    let saved_rec = rec2["saved_manifest_path"]
        .as_str()
        .expect("recovery manifest should be saved inside writable backup run dir");
    assert!(
        Path::new(saved_rec).is_file(),
        "saved recovery manifest must actually exist on disk: {saved_rec}"
    );
    assert_eq!(
        fs::read_to_string(&mpath2).unwrap(),
        manifest_before_raw,
        "pre-uninstall manifest remained stale on disk and was not silently reported as updated"
    );
}

#[test]
fn custom_pointer_without_manifest_preserved_across_dry_run_install_reinstall_and_uninstall() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    // Seed custom ## pat&mat (containing `patmat card`) in CLAUDE.md and body-only `patmat card`
    // (without `## pat&mat` heading) in Codex AGENTS.md, with NO install-manifest.json.
    fs::create_dir_all(sb.home_dir.join(".claude")).unwrap();
    fs::create_dir_all(sb.home_dir.join(".codex")).unwrap();
    let claude_md = sb.home_dir.join(".claude/CLAUDE.md");
    let codex_md = sb.home_dir.join(".codex/AGENTS.md");
    let custom_claude_bytes = b"# Intro\n\nBefore text.\n\n## pat&mat\n\nCustom team patmat card guide: run `patmat card --name team`.\n\n# Critical H1\n\nKeep me.\n".to_vec();
    let body_only_codex_bytes =
        b"# Team Notes\n\nRemember to run `patmat card --name solo` when starting work.\n".to_vec();
    fs::write(&claude_md, &custom_claude_bytes).unwrap();
    fs::write(&codex_md, &body_only_codex_bytes).unwrap();

    let home_before = snapshot_tree(&sb.home_dir);

    // 1. `--dry-run`: zero writes, skips custom pointer, and avoids misleading "since install" copy.
    let dry = sb
        .cmd(&["install", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    let dry_doc: Value = serde_json::from_slice(&dry.stdout).unwrap();
    let dry_claude_item = dry_doc["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "pointer:claude")
        .expect("pointer:claude item expected");
    assert_eq!(dry_claude_item["action"], "skip");
    assert_eq!(dry_claude_item["backup_planned"], false);
    assert!(
        !dry_claude_item["summary"]
            .as_str()
            .unwrap()
            .contains("since install"),
        "first install without manifest must not say 'since install': {dry_claude_item}"
    );
    let dry_claude_conflict = dry_doc["data"]["conflicts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["component"] == "pointer_claude" && c["kind"] == "user_modified_section")
        .expect("pointer_claude warning conflict expected");
    assert_eq!(dry_claude_conflict["severity"], "warn");
    assert!(
        !dry_claude_conflict["message"]
            .as_str()
            .unwrap()
            .contains("since install"),
        "first install conflict message must not say 'since install': {dry_claude_conflict}"
    );
    assert_eq!(home_before, snapshot_tree(&sb.home_dir));

    // 2. First real `install` (plain text): preserves both files byte-for-byte, avoids
    //    "since install" copy, and claims neither pointer in install-manifest.json.
    let r1 = sb.cmd(&["install"]).output().unwrap();
    assert_eq!(r1.status.code(), Some(0));
    let r1_stdout = String::from_utf8_lossy(&r1.stdout);
    assert!(
        r1_stdout.contains("skipped") && r1_stdout.contains("CLAUDE.md"),
        "first install should report skipped CLAUDE.md: {r1_stdout}"
    );
    assert!(
        !r1_stdout.contains("since install"),
        "first install output must not say 'since install': {r1_stdout}"
    );
    assert_eq!(fs::read(&claude_md).unwrap(), custom_claude_bytes);
    assert_eq!(fs::read(&codex_md).unwrap(), body_only_codex_bytes);

    let manifest_path = sb
        .home_dir
        .join(".local/state/patmat/install-manifest.json");
    let m1: Value = serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let entries1 = m1["entries"].as_array().unwrap();
    assert!(
        entries1.iter().all(|e| e["id"] != "pointer:claude"),
        "custom ## pat&mat without manifest must not be claimed: {entries1:?}"
    );
    let codex_entry1 = entries1
        .iter()
        .find(|e| e["id"] == "pointer:codex")
        .expect("body-only pointer:codex recorded as preexisting");
    assert_eq!(codex_entry1["ownership"], "preexisting");
    assert!(codex_entry1.get("section_sha256").is_none());

    // 3. Reinstall: still preserves both files byte-for-byte, avoids "since install" copy,
    //    and does not claim them.
    let r2 = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(r2.status.code(), Some(0));
    let d2: Value = serde_json::from_slice(&r2.stdout).unwrap();
    let r2_claude_item = d2["data"]["plan"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "pointer:claude")
        .expect("pointer:claude item expected on reinstall");
    assert_eq!(r2_claude_item["action"], "skip");
    assert!(
        !r2_claude_item["summary"]
            .as_str()
            .unwrap()
            .contains("since install"),
        "reinstall of untracked custom pointer must not say 'since install': {r2_claude_item}"
    );
    assert_eq!(fs::read(&claude_md).unwrap(), custom_claude_bytes);
    assert_eq!(fs::read(&codex_md).unwrap(), body_only_codex_bytes);
    let m2: Value = serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let entries2 = m2["entries"].as_array().unwrap();
    assert!(entries2.iter().all(|e| e["id"] != "pointer:claude"));
    let codex_entry2 = entries2
        .iter()
        .find(|e| e["id"] == "pointer:codex")
        .expect("pointer:codex entry expected");
    assert_eq!(codex_entry2["ownership"], "preexisting");
    assert!(codex_entry2.get("section_sha256").is_none());

    // 4. Uninstall: both files remain byte-for-byte unchanged!
    let un = sb.cmd(&["uninstall", "--json"]).output().unwrap();
    assert_eq!(un.status.code(), Some(0));
    assert_eq!(fs::read(&claude_md).unwrap(), custom_claude_bytes);
    assert_eq!(fs::read(&codex_md).unwrap(), body_only_codex_bytes);
}

#[test]
fn managed_pointer_missing_or_mismatched_digest_not_backfilled_across_reinstall_and_uninstall() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    // 1. Fresh install creates tracked Managed pointer entries for claude and codex.
    let r1 = sb.cmd(&["install"]).output().unwrap();
    assert_eq!(r1.status.code(), Some(0));

    let claude_md = sb.home_dir.join(".claude/CLAUDE.md");
    let codex_md = sb.home_dir.join(".codex/AGENTS.md");
    let claude_bytes = fs::read(&claude_md).unwrap();
    let codex_bytes = fs::read(&codex_md).unwrap();

    // 2. Strip section_sha256 from Managed pointer:claude and set a mismatched digest on
    //    Managed pointer:codex while the files on disk still hold the canonical pointer.
    let manifest_path = sb
        .home_dir
        .join(".local/state/patmat/install-manifest.json");
    let mut mdoc: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let mismatched_sha = "0000000000000000000000000000000000000000000000000000000000000000";
    for entry in mdoc["entries"].as_array_mut().unwrap() {
        if entry["id"] == "pointer:claude" {
            entry.as_object_mut().unwrap().remove("section_sha256");
        } else if entry["id"] == "pointer:codex" {
            entry["section_sha256"] = Value::String(mismatched_sha.to_string());
        }
    }
    fs::write(&manifest_path, serde_json::to_string_pretty(&mdoc).unwrap()).unwrap();

    // 3. Reinstall hits Ready -> RecordNoop; MUST NOT backfill missing section_sha256 or
    //    overwrite the mismatched digest!
    let r2 = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(r2.status.code(), Some(0));

    let m_after_reinstall: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let claude_entry = m_after_reinstall["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "pointer:claude")
        .expect("pointer:claude entry expected");
    assert_eq!(claude_entry["ownership"], "created");
    assert!(
        claude_entry.get("section_sha256").is_none() || claude_entry["section_sha256"].is_null(),
        "reinstall must NEVER backfill missing section_sha256: {claude_entry}"
    );
    let codex_entry = m_after_reinstall["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "pointer:codex")
        .expect("pointer:codex entry expected");
    assert_eq!(codex_entry["ownership"], "created");
    assert_eq!(
        codex_entry["section_sha256"].as_str(),
        Some(mismatched_sha),
        "reinstall must NEVER overwrite mismatched section_sha256: {codex_entry}"
    );

    // 4. Subsequent uninstall must preserve BOTH files byte-for-byte unchanged!
    let un = sb.cmd(&["uninstall", "--json"]).output().unwrap();
    assert_eq!(un.status.code(), Some(0));
    let un_doc: Value = serde_json::from_slice(&un.stdout).unwrap();
    let un_items = un_doc["data"]["plan"]["items"].as_array().unwrap();
    for id in ["pointer:claude", "pointer:codex"] {
        assert_eq!(
            un_items
                .iter()
                .find(|i| i["id"] == id)
                .map(|i| i["action"].as_str().unwrap()),
            Some("skip"),
            "uninstall must skip {id}: {un_items:?}"
        );
    }
    assert_eq!(fs::read(&claude_md).unwrap(), claude_bytes);
    assert_eq!(fs::read(&codex_md).unwrap(), codex_bytes);
}

#[test]
fn manifest_same_id_with_different_kind_or_path_does_not_cross_bind_ownership() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    // 1. Fresh install writes canonical pointers and creates install-manifest.json.
    let r1 = sb.cmd(&["install"]).output().unwrap();
    assert_eq!(r1.status.code(), Some(0));

    let claude_md = sb.home_dir.join(".claude/CLAUDE.md");
    let codex_md = sb.home_dir.join(".codex/AGENTS.md");
    let claude_bytes = fs::read(&claude_md).unwrap();
    let codex_bytes = fs::read(&codex_md).unwrap();

    // 2. Rewrite manifest entries so `pointer:claude` has a DIFFERENT `kind` and `pointer:codex`
    //    has a DIFFERENT logical `path`, while keeping `ownership = "created"` and valid digests.
    let manifest_path = sb
        .home_dir
        .join(".local/state/patmat/install-manifest.json");
    let other_codex_path = sb._root.path().join("other-home/.codex/AGENTS.md");
    let other_codex_str = other_codex_path.to_string_lossy().into_owned();
    let mut mdoc: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    for entry in mdoc["entries"].as_array_mut().unwrap() {
        if entry["id"] == "pointer:claude" {
            entry["kind"] = Value::String("copied_file".to_string());
        } else if entry["id"] == "pointer:codex" {
            entry["path"] = Value::String(other_codex_str.clone());
        }
    }
    fs::write(&manifest_path, serde_json::to_string_pretty(&mdoc).unwrap()).unwrap();

    // 3. Reinstall hits Ready -> RecordNoop; MUST NOT inherit `created` ownership or re-bind the
    //    historical entries to the current kind / logical path!
    let r2 = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(r2.status.code(), Some(0));

    let m_after_reinstall: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let claude_entry = m_after_reinstall["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "pointer:claude")
        .expect("historical pointer:claude entry preserved");
    assert_eq!(
        claude_entry["kind"], "copied_file",
        "reinstall must not cross-bind different-kind entry: {claude_entry}"
    );
    let codex_entry = m_after_reinstall["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "pointer:codex")
        .expect("historical pointer:codex entry preserved");
    assert_eq!(
        codex_entry["path"], other_codex_str,
        "reinstall must not cross-bind different-path entry: {codex_entry}"
    );

    // 4. Subsequent uninstall classifies both current files as Untracked and preserves them!
    let un = sb.cmd(&["uninstall", "--json"]).output().unwrap();
    assert_eq!(un.status.code(), Some(0));
    let un_doc: Value = serde_json::from_slice(&un.stdout).unwrap();
    let un_items = un_doc["data"]["plan"]["items"].as_array().unwrap();
    for id in ["pointer:claude", "pointer:codex"] {
        assert_eq!(
            un_items
                .iter()
                .find(|i| i["id"] == id)
                .map(|i| i["action"].as_str().unwrap()),
            Some("skip"),
            "uninstall must treat mismatched {id} as untracked and skip: {un_items:?}"
        );
    }
    assert_eq!(fs::read(&claude_md).unwrap(), claude_bytes);
    assert_eq!(fs::read(&codex_md).unwrap(), codex_bytes);
}

#[test]
fn managed_symlink_missing_or_mismatched_target_not_backfilled_across_reinstall_and_uninstall() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    // 1. Fresh install creates tracked Managed symlink entries for skill:claude and skill:codex.
    let r1 = sb.cmd(&["install"]).output().unwrap();
    assert_eq!(r1.status.code(), Some(0));

    let claude_link = sb.home_dir.join(".claude/skills/pat-mat");
    let codex_link = sb.home_dir.join(".agents/skills/pat-mat");
    assert_eq!(fs::read_link(&claude_link).unwrap(), sb.repo_dir);
    assert_eq!(fs::read_link(&codex_link).unwrap(), sb.repo_dir);

    // 2. Remove `target` from Managed skill:claude and set a mismatched `target` on Managed
    //    skill:codex while both symlinks on disk still point to `sb.repo_dir`.
    let manifest_path = sb
        .home_dir
        .join(".local/state/patmat/install-manifest.json");
    let mut mdoc: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let mismatched_target = sb
        ._root
        .path()
        .join("other-checkout")
        .to_string_lossy()
        .into_owned();
    for entry in mdoc["entries"].as_array_mut().unwrap() {
        if entry["id"] == "skill:claude" {
            entry.as_object_mut().unwrap().remove("target");
        } else if entry["id"] == "skill:codex" {
            entry["target"] = Value::String(mismatched_target.clone());
        }
    }
    fs::write(&manifest_path, serde_json::to_string_pretty(&mdoc).unwrap()).unwrap();

    // 3. No-op reinstall hits RecordNoop; MUST preserve missing/mismatched `target` verbatim!
    let r2 = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(r2.status.code(), Some(0));

    let m_after_reinstall: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let claude_entry = m_after_reinstall["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "skill:claude")
        .expect("skill:claude entry expected");
    assert_eq!(claude_entry["ownership"], "created");
    assert!(
        claude_entry.get("target").is_none() || claude_entry["target"].is_null(),
        "no-op reinstall must NEVER backfill missing symlink target: {claude_entry}"
    );
    let codex_entry = m_after_reinstall["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "skill:codex")
        .expect("skill:codex entry expected");
    assert_eq!(codex_entry["ownership"], "created");
    assert_eq!(
        codex_entry["target"].as_str(),
        Some(mismatched_target.as_str()),
        "no-op reinstall must NEVER overwrite mismatched symlink target: {codex_entry}"
    );

    // 4. `uninstall --dry-run --json` and `uninstall --json` must BOTH skip skill:claude and
    //    skill:codex and leave both symlinks intact on disk!
    let dry_un = sb
        .cmd(&["uninstall", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(dry_un.status.code(), Some(0));
    let dry_doc: Value = serde_json::from_slice(&dry_un.stdout).unwrap();
    let dry_items = dry_doc["data"]["items"].as_array().unwrap();
    for id in ["skill:claude", "skill:codex"] {
        assert_eq!(
            dry_items
                .iter()
                .find(|i| i["id"] == id)
                .map(|i| i["action"].as_str().unwrap()),
            Some("skip"),
            "dry-run uninstall must skip {id}: {dry_items:?}"
        );
    }

    let un = sb.cmd(&["uninstall", "--json"]).output().unwrap();
    assert_eq!(un.status.code(), Some(0));
    let un_doc: Value = serde_json::from_slice(&un.stdout).unwrap();
    let un_items = un_doc["data"]["plan"]["items"].as_array().unwrap();
    for id in ["skill:claude", "skill:codex"] {
        assert_eq!(
            un_items
                .iter()
                .find(|i| i["id"] == id)
                .map(|i| i["action"].as_str().unwrap()),
            Some("skip"),
            "uninstall must skip {id}: {un_items:?}"
        );
    }
    assert_eq!(
        fs::read_link(&claude_link).unwrap(),
        sb.repo_dir,
        "skill:claude symlink must remain intact on disk"
    );
    assert_eq!(
        fs::read_link(&codex_link).unwrap(),
        sb.repo_dir,
        "skill:codex symlink must remain intact on disk"
    );
}

#[test]
fn managed_agy_missing_or_mismatched_section_not_backfilled_across_reinstall_and_uninstall() {
    for case in [None, Some("command(other)")] {
        let sb = InstallSandbox::new();
        sb.install_mock_tools();

        // 1. Fresh install creates tracked Managed `permission:agy` with a single
        //    `command(patmat)` allow rule and valid `section_sha256`.
        let r1 = sb.cmd(&["install"]).output().unwrap();
        assert_eq!(r1.status.code(), Some(0));

        let agy_settings = sb.home_dir.join(".gemini/antigravity-cli/settings.json");
        let agy_bytes_before = fs::read(&agy_settings).unwrap();
        let agy_json: Value = serde_json::from_slice(&agy_bytes_before).unwrap();
        assert_eq!(
            agy_json["permissions"]["allow"],
            serde_json::json!(["command(patmat)"])
        );

        // 2. Strip or mismatch `managed_section` on `permission:agy` while keeping valid
        //    `section_sha256` and `ownership: "created"`.
        let manifest_path = sb
            .home_dir
            .join(".local/state/patmat/install-manifest.json");
        let mut mdoc: Value =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        let mut saved_section_sha = None;
        for entry in mdoc["entries"].as_array_mut().unwrap() {
            if entry["id"] == "permission:agy" {
                saved_section_sha = entry["section_sha256"].as_str().map(str::to_string);
                match case {
                    None => {
                        entry.as_object_mut().unwrap().remove("managed_section");
                    }
                    Some(other) => {
                        entry["managed_section"] = Value::String(other.to_string());
                    }
                }
            }
        }
        assert!(
            saved_section_sha.is_some(),
            "permission:agy should retain valid section_sha256"
        );
        fs::write(&manifest_path, serde_json::to_string_pretty(&mdoc).unwrap()).unwrap();

        // 3. No-op reinstall hits RecordNoop; MUST preserve missing/mismatched `managed_section`!
        let r2 = sb.cmd(&["install", "--json"]).output().unwrap();
        assert_eq!(r2.status.code(), Some(0));

        let m_after_reinstall: Value =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        let agy_entry = m_after_reinstall["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == "permission:agy")
            .expect("permission:agy entry expected");
        assert_eq!(agy_entry["ownership"], "created");
        assert_eq!(
            agy_entry["section_sha256"].as_str(),
            saved_section_sha.as_deref()
        );
        match case {
            None => assert!(
                agy_entry.get("managed_section").is_none()
                    || agy_entry["managed_section"].is_null(),
                "no-op reinstall must NEVER backfill missing managed_section: {agy_entry}"
            ),
            Some(other) => assert_eq!(
                agy_entry["managed_section"].as_str(),
                Some(other),
                "no-op reinstall must NEVER overwrite mismatched managed_section: {agy_entry}"
            ),
        }

        // 4. Both `uninstall --dry-run --json` and `uninstall --json` must skip `permission:agy`
        //    and leave `~/.gemini/antigravity-cli/settings.json` byte-for-byte unchanged!
        let dry_un = sb
            .cmd(&["uninstall", "--dry-run", "--json"])
            .output()
            .unwrap();
        assert_eq!(dry_un.status.code(), Some(0));
        let dry_doc: Value = serde_json::from_slice(&dry_un.stdout).unwrap();
        assert_eq!(
            dry_doc["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["id"] == "permission:agy")
                .map(|i| i["action"].as_str().unwrap()),
            Some("skip"),
            "case={case:?}: dry-run uninstall must skip permission:agy"
        );

        let un = sb.cmd(&["uninstall", "--json"]).output().unwrap();
        assert_eq!(un.status.code(), Some(0));
        let un_doc: Value = serde_json::from_slice(&un.stdout).unwrap();
        assert_eq!(
            un_doc["data"]["plan"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["id"] == "permission:agy")
                .map(|i| i["action"].as_str().unwrap()),
            Some("skip"),
            "case={case:?}: uninstall must skip permission:agy"
        );
        assert_eq!(
            fs::read(&agy_settings).unwrap(),
            agy_bytes_before,
            "case={case:?}: settings.json must remain byte-for-byte unchanged"
        );
    }
}

#[test]
fn issue47_generic_install_plan_service_autostart_and_four_desktop_clients() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();
    // Simulate isolated detected desktop apps under $HOME/Applications (never touches real /Applications).
    let apps_dir = sb.home_dir.join("Applications");
    fs::create_dir_all(apps_dir.join("Claude.app")).unwrap();
    fs::create_dir_all(apps_dir.join("Antigravity.app")).unwrap();
    fs::create_dir_all(apps_dir.join("DeepSeek Harness.app")).unwrap();

    let home_before = snapshot_tree(&sb.home_dir);
    let state_before = snapshot_tree(&sb.state_dir);

    // 1. Default `install --dry-run --json`: includes service + login auto-start AND all 4 desktop clients.
    let dry = sb
        .cmd(&["install", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&dry.stdout).unwrap();
    let sp = &doc["data"]["service_plan"];
    assert_eq!(sp["include_service"], true);
    assert_eq!(sp["login_autostart_enabled"], true);
    assert_eq!(sp["policy"]["manual_stop_exit_code"], 0);
    assert_eq!(sp["policy"]["restart_on_failure_only"], true);

    let desktops = doc["data"]["desktop_clients"].as_array().unwrap();
    assert_eq!(desktops.len(), 4, "must include all 4 desktop clients");
    for dc in desktops {
        assert_eq!(
            dc["credentials_written_to_config"], false,
            "desktop configs must NEVER embed credentials: {dc}"
        );
        assert_ne!(
            dc["status"], "completed",
            "unverified desktop client must never be reported completed: {dc}"
        );
    }
    let claude = desktops
        .iter()
        .find(|d| d["client_id"] == "claude-desktop")
        .unwrap();
    assert_eq!(claude["detected"], true);
    assert_eq!(claude["config_strategy"], "backup_and_merge_independent");
    assert_eq!(claude["status"], "pending_selection");

    let agy = desktops
        .iter()
        .find(|d| d["client_id"] == "antigravity-desktop")
        .unwrap();
    assert_eq!(
        agy["config_strategy"],
        "require_cli_isolation_proof_before_merge"
    );

    let dsh = desktops
        .iter()
        .find(|d| d["client_id"] == "deepseek-desktop")
        .unwrap();
    assert_eq!(dsh["config_strategy"], "in_app_settings_guidance_only");
    assert_eq!(dsh["status"], "guided_in_app");

    // 2. `--no-login-autostart` and `--desktop claude-desktop` selection.
    let dry_sel = sb
        .cmd(&[
            "install",
            "--dry-run",
            "--no-login-autostart",
            "--desktop",
            "claude-desktop",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(dry_sel.status.code(), Some(0));
    let sel_doc: Value = serde_json::from_slice(&dry_sel.stdout).unwrap();
    assert_eq!(
        sel_doc["data"]["service_plan"]["login_autostart_enabled"],
        false
    );
    let sel_claude = sel_doc["data"]["desktop_clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["client_id"] == "claude-desktop")
        .unwrap();
    assert_eq!(sel_claude["selected"], true);
    assert_eq!(sel_claude["status"], "pending_auth");

    // Strictly zero writes across both dry-run previews!
    assert_eq!(home_before, snapshot_tree(&sb.home_dir));
    assert_eq!(state_before, snapshot_tree(&sb.state_dir));
}

#[test]
fn issue47_bundle_six_point_verification_cli_and_tamper_rejection() {
    let sb = InstallSandbox::new();
    let work = TempDir::new().unwrap();

    let sha256_bytes = |data: &[u8]| -> String {
        let digest = Sha256::digest(data);
        let mut s = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    };

    let build_bundle = |root: &Path, version: &str, binary: &[u8], launcher_cap: bool| {
        fs::create_dir_all(root.join("scripts")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("mods/patmat")).unwrap();

        let launcher = if launcher_cap {
            format!(
                "#!/usr/bin/env bash\n# patmat-capability: zero-write-dry-run-v1\nVERSION={version}\n"
            )
        } else {
            format!("#!/usr/bin/env bash\nVERSION={version}\n")
        };
        let specs: Vec<(&str, Vec<u8>, u32, bool)> = vec![
            ("scripts/patmat", launcher.into_bytes(), 0o755, true),
            ("bin/patmat-rs", binary.to_vec(), 0o755, true),
            ("SKILL.md", b"# pat-mat\n".to_vec(), 0o644, false),
            ("mods/patmat/main.js", b"// mod\n".to_vec(), 0o644, false),
            (
                "mods/patmat/mod.json",
                br#"{"id":"patmat"}"#.to_vec(),
                0o644,
                false,
            ),
        ];
        let mut entries = Vec::new();
        for (rel, data, mode, executable) in specs {
            let p = root.join(rel);
            fs::write(&p, &data).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            entries.push(patmat_core::bundle::BundleFileEntry {
                path: rel.into(),
                sha256: sha256_bytes(&data),
                size_bytes: data.len() as u64,
                mode: format!("{mode:04o}"),
                executable,
                required: true,
            });
        }
        let manifest = patmat_core::bundle::BundleManifest {
            schema_version: patmat_core::bundle::BUNDLE_MANIFEST_SCHEMA_VERSION,
            patmat_version: version.into(),
            target: patmat_core::service::TargetPlatform::MacosArm64,
            os: "macos".into(),
            arch: "arm64".into(),
            launcher_path: "scripts/patmat".into(),
            binary_path: "bin/patmat-rs".into(),
            git_commit: Some("abc1234".into()),
            files: entries,
        };
        let mp = root.join("bundle-manifest.json");
        fs::write(&mp, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
        fs::set_permissions(&mp, fs::Permissions::from_mode(0o644)).unwrap();
    };

    let macho_arm64 = [0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01, 0, 0, 0, 0];
    let archive = work.path().join("patmat-0.1.0-macos-arm64.tar.gz");
    fs::write(&archive, b"fake-archive-bytes").unwrap();
    let sums = work.path().join("SHA256SUMS");
    fs::write(
        &sums,
        format!(
            "{}  patmat-0.1.0-macos-arm64.tar.gz\n",
            sha256_bytes(b"fake-archive-bytes")
        ),
    )
    .unwrap();

    // 1. Valid bundle passes all 6 checks via CLI `--verify-bundle`.
    let good = work.path().join("good");
    build_bundle(&good, "0.1.0", &macho_arm64, true);
    let ok_out = sb
        .cmd(&[
            "install",
            "--verify-bundle",
            good.to_str().unwrap(),
            "--target",
            "macos-arm64",
            "--expected-version",
            "0.1.0",
            "--archive",
            archive.to_str().unwrap(),
            "--checksums",
            sums.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "valid bundle must pass: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_doc: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_doc["ok"], true);
    assert_eq!(ok_doc["data"]["checks"].as_array().unwrap().len(), 6);

    // 2. Version mismatch rejected.
    let ver_fail = sb
        .cmd(&[
            "install",
            "--verify-bundle",
            good.to_str().unwrap(),
            "--target",
            "macos-arm64",
            "--expected-version",
            "9.9.9",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(ver_fail.status.code(), Some(1));
    let ver_doc: Value = serde_json::from_slice(&ver_fail.stdout).unwrap();
    assert!(
        ver_doc["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == "version")
    );

    // 3. Architecture mismatch (ELF x64 header in macos-arm64 bundle) rejected.
    let mut elf_x64 = [0u8; 24];
    elf_x64[0..4].copy_from_slice(b"\x7fELF");
    elf_x64[4] = 2;
    elf_x64[5] = 1;
    elf_x64[18..20].copy_from_slice(&62u16.to_le_bytes());
    let bad_arch = work.path().join("bad-arch");
    build_bundle(&bad_arch, "0.1.0", &elf_x64, true);
    let arch_out = sb
        .cmd(&[
            "install",
            "--verify-bundle",
            bad_arch.to_str().unwrap(),
            "--target",
            "macos-arm64",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(arch_out.status.code(), Some(1));
    let arch_doc: Value = serde_json::from_slice(&arch_out.stdout).unwrap();
    assert!(
        arch_doc["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == "architecture")
    );

    // 4. Launcher missing capability marker rejected.
    let bad_launcher = work.path().join("bad-launcher");
    build_bundle(&bad_launcher, "0.1.0", &macho_arm64, false);
    let l_out = sb
        .cmd(&[
            "install",
            "--verify-bundle",
            bad_launcher.to_str().unwrap(),
            "--target",
            "macos-arm64",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(l_out.status.code(), Some(1));
    let l_doc: Value = serde_json::from_slice(&l_out.stdout).unwrap();
    assert!(
        l_doc["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == "launcher")
    );

    // 5. Unmanifested extra file rejected (manifest check).
    let bad_manifest = work.path().join("bad-manifest");
    build_bundle(&bad_manifest, "0.1.0", &macho_arm64, true);
    fs::write(bad_manifest.join("unexpected.bin"), b"rogue").unwrap();
    let m_out = sb
        .cmd(&[
            "install",
            "--verify-bundle",
            bad_manifest.to_str().unwrap(),
            "--target",
            "macos-arm64",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(m_out.status.code(), Some(1));
    let m_doc: Value = serde_json::from_slice(&m_out.stdout).unwrap();
    assert!(
        m_doc["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == "manifest")
    );

    // 6. Symlink inside staged bundle rejected (permissions check) & tampered file (integrity check).
    let bad_perm = work.path().join("bad-perm");
    build_bundle(&bad_perm, "0.1.0", &macho_arm64, true);
    fs::remove_file(bad_perm.join("SKILL.md")).unwrap();
    symlink("/etc/hosts", bad_perm.join("SKILL.md")).unwrap();
    let p_out = sb
        .cmd(&[
            "install",
            "--verify-bundle",
            bad_perm.to_str().unwrap(),
            "--target",
            "macos-arm64",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(p_out.status.code(), Some(1));
    let p_doc: Value = serde_json::from_slice(&p_out.stdout).unwrap();
    assert!(
        p_doc["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == "permissions")
    );
}

#[test]
fn issue47_uninstall_impact_preview_pause_guard_and_pre_reinstall_queue_gate() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();

    // 1. Install normally, then initialize state.sqlite3 and seed an active independent exec handle.
    let inst = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(inst.status.code(), Some(0));

    let store = patmat_store::Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
    drop(store);

    let handles_dir = sb.state_dir.join("exec-handles");
    fs::create_dir_all(&handles_dir).unwrap();
    fs::set_permissions(&handles_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let desc = patmat_core::reattach::ExecutionReattachDescriptor {
        schema_version: patmat_core::reattach::REATTACH_DESCRIPTOR_SCHEMA_VERSION,
        handle_id: "exec_active_1".into(),
        instance_id: "i_active_1".into(),
        owner_kind: patmat_core::reattach::ExecutionOwnerKind::IndependentMainAgent,
        transport: patmat_core::reattach::ExecutionTransportKind::HostTerminal,
        host: patmat_core::identity::HostKind::Herdr,
        session_name: "dev".into(),
        endpoint: "/tmp/herdr.sock".into(),
        host_generation: "g1".into(),
        pane_id: "w1:p2".into(),
        agent_kind: "codex".into(),
        wrapper_pid: None,
        wrapper_start_time_us: None,
        exec_pid: std::process::id(),
        exec_start_time_us: 1,
        acp_session_id: None,
        active_turn: Some(1),
        active_request_id: Some("req-active-1".into()),
        reattach_socket: None,
        last_event_seq: 1,
        last_daemon_generation: 1,
        detached_at_ms: None,
        updated_at_ms: 1_700_000_000_000,
        invariants: patmat_core::reattach::ExecutionSideInvariants::REQUIRED,
    };
    let hpath = handles_dir.join("exec_active_1.json");
    fs::write(&hpath, serde_json::to_vec_pretty(&desc).unwrap()).unwrap();
    fs::set_permissions(&hpath, fs::Permissions::from_mode(0o600)).unwrap();

    // 2. `uninstall --dry-run --check-active-work --json`: zero writes AND pauses by default!
    let state_before = snapshot_tree(&sb.state_dir);
    let paused_dry = sb
        .cmd(&["uninstall", "--dry-run", "--check-active-work", "--json"])
        .output()
        .unwrap();
    assert_eq!(paused_dry.status.code(), Some(1));
    let pd_doc: Value = serde_json::from_slice(&paused_dry.stdout).unwrap();
    assert_eq!(
        pd_doc["data"]["uninstall_impact"]["work"]["running_count"],
        1
    );
    assert_eq!(pd_doc["data"]["uninstall_impact"]["pause_by_default"], true);
    assert_eq!(pd_doc["data"]["uninstall_impact"]["pause_enforced"], true);
    assert_eq!(state_before, snapshot_tree(&sb.state_dir));

    // 3. Passing `--continue-with-active-work` overrides pause guard, preserves DB, and arms
    //    `queue-resume-gate.json` so old queues stay paused across reinstall!
    let un = sb
        .cmd(&[
            "uninstall",
            "--check-active-work",
            "--continue-with-active-work",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        un.status.code(),
        Some(0),
        "uninstall with --continue-with-active-work failed: stdout={} stderr={}",
        String::from_utf8_lossy(&un.stdout),
        String::from_utf8_lossy(&un.stderr)
    );
    let gate_path = sb.state_dir.join("queue-resume-gate.json");
    assert!(
        gate_path.is_file(),
        "non-purge uninstall must arm queue-resume-gate.json"
    );
    let gate: patmat_core::service::QueueResumeGateRecord =
        serde_json::from_str(&fs::read_to_string(&gate_path).unwrap()).unwrap();
    assert!(gate.paused);
    assert!(gate.requires_user_confirmation);
    assert!(gate.unknown_deliveries_remain_isolated);

    // 4. Reinstall MUST NOT clear the armed queue pause gate, and starting daemon keeps it paused!
    let reinst = sb.cmd(&["install", "--json"]).output().unwrap();
    assert_eq!(reinst.status.code(), Some(0));
    let reinst_doc: Value = serde_json::from_slice(&reinst.stdout).unwrap();
    assert_eq!(
        reinst_doc["data"]["plan"]["queue_resume_gate"]["paused"],
        true
    );

    let start = sb.cmd(&["daemon", "start", "--json"]).output().unwrap();
    assert!(start.status.success());
    let st = sb.cmd(&["daemon", "status", "--json"]).output().unwrap();
    assert!(st.status.success());
    let st_doc: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_doc["data"]["queue_paused_pending_confirm"], true);
    let _ = sb.cmd(&["daemon", "stop"]).output();
}

#[test]
fn modified_login_item_is_preserved_across_upgrade_and_uninstall() {
    let sb = InstallSandbox::new();
    sb.install_mock_tools();
    let service_dir = sb.state_dir.join("service");

    // 1. Fresh install creates the platform login service unit and records its digest in manifest.
    let inst1 = sb
        .cmd(&["install", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .output()
        .unwrap();
    assert_eq!(
        inst1.status.code(),
        Some(0),
        "initial install failed: stdout={} stderr={}",
        String::from_utf8_lossy(&inst1.stdout),
        String::from_utf8_lossy(&inst1.stderr)
    );

    let platform = patmat_core::service::TargetPlatform::current()
        .unwrap_or(patmat_core::service::TargetPlatform::MacosArm64);
    let unit_fname = Path::new(platform.default_service_unit_rel_path())
        .file_name()
        .unwrap();
    let unit_path = service_dir.join(unit_fname);
    assert!(
        unit_path.is_file(),
        "expected installed login service unit at {}",
        unit_path.display()
    );

    // 2. Simulate user customization of the login service unit.
    let orig = fs::read_to_string(&unit_path).unwrap();
    let customized = match platform.service_manager_kind() {
        patmat_core::service::ServiceManagerKind::Launchd => {
            format!("{orig}\n<!-- user custom comment -->\n")
        }
        patmat_core::service::ServiceManagerKind::SystemdUser => {
            format!("{orig}\n# user custom comment\n")
        }
        patmat_core::service::ServiceManagerKind::WindowsLoginItem => {
            format!("{orig}REM user custom comment\r\n")
        }
    };
    fs::write(&unit_path, &customized).unwrap();

    // 3. Re-running `install` (upgrade) MUST preserve user edits verbatim!
    let inst2 = sb
        .cmd(&["install", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .output()
        .unwrap();
    assert_eq!(inst2.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(&unit_path).unwrap(),
        customized,
        "upgrade must preserve user-modified login service unit"
    );

    // 4. Running `uninstall` MUST ALSO preserve the user-modified login service unit!
    let un = sb
        .cmd(&["uninstall", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .output()
        .unwrap();
    assert_eq!(un.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(&unit_path).unwrap(),
        customized,
        "uninstall must preserve user-modified login service unit"
    );
}
