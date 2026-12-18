//! Deterministic cross-platform and sandboxed end-to-end verification tests for
//! GitHub Issue #51 (`[48] Windows x64 发行、认证与登录启动`; ADR 0004, ADR 0005, ADR 0008, ADR 0009).
//!
//! Runs deterministically on BOTH macOS/Linux hosts and native Windows x64 CI (`windows-latest`),
//! strictly isolating every filesystem and environment path inside `TempDir` and NEVER modifying
//! any real user environment, registry, Startup folder, or paid LLM provider.
//!
//! Coverage:
//! 1. Windows x64 (`windows-x64`) standalone release bundle 6-point pre-swap verification via the
//!    compiled `patmat-rs install --verify-bundle` CLI (valid PE32+ x86-64 bundle + all negative
//!    tamper/arch/version/launcher/manifest/permission checks).
//! 2. Windows per-user login startup item planning, ownership-tagged `.cmd` installation, passive
//!    zero-wake inspection, selective ownership-guarded uninstall (preserving foreign and
//!    user-modified startup items), and HKCU `Run` selective removal policy.
//! 3. Windows protected local transport security policy: owner-only SDDL & DACL audit rejecting
//!    broad/foreign trustees, local Named Pipe policy (`PIPE_REJECT_REMOTE_CLIENTS` + local pipe
//!    name validation + peer SID/PID fail-closed verification), and per-user wake Mutex naming.
//! 4. Windows native local user authentication fail-closed policy (CredUI Win32 error mapping,
//!    cancel/timeout/Session-0/wrong-SID/unavailable denials, `pair`/`upgrade`/`revoke` independent
//!    auth guard) and Windows caller-instance binding matrix (ordinary process, env-copy, child,
//!    subshell, sub-agent, reopened terminal, PID reuse, exe swap, unbindable fallback).
//! 5. Windows desktop client plans (`claude-desktop`, `antigravity-desktop`, `codex-desktop`,
//!    `deepseek-desktop`) enforcing Windows config paths, Claude backup+merge, Antigravity/Codex
//!    shared-config CLI isolation proof fail-closed gate, DeepSeek guidance-only, zero credentials,
//!    unrelated entry preservation, and pending-until-connected status.
//! 6. Static contract checks for `install.ps1`, `scripts/patmat.cmd`,
//!    `scripts/package-windows-bundle.ps1`, and `.github/workflows/windows-x64.yml`.
//! 7. Sandboxed compiled `patmat-rs` lifecycle tests (`feature = "test-support"`): passive zero-wake
//!    status/doctor, concurrent wake single-instance lock, manual stop + same-logon-session
//!    suppression + re-login wake, restart handoff, `--yes` rejection, 13 management CLI operations,
//!    auth cancel/timeout negatives, upgrade data preservation, uninstall active-work pause,
//!    reinstall old-queue pause gate, and explicit purge.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use patmat::desktop::{
    DesktopIsolationKind, DesktopPairingSnapshot, DesktopPairingState, DesktopVerificationStatus,
    IsolationProofResult,
};
use patmat::service_windows::{
    WindowsHkcuRunDecision, WindowsLoginItemRemovalDecision, build_windows_service_install_plan,
    compute_windows_install_id, evaluate_hkcu_run_value_removal,
    evaluate_windows_login_item_removal, install_windows_login_item, parse_windows_login_item,
    probe_windows_login_item_readonly, render_windows_login_item_cmd,
    resolve_windows_login_unit_path, uninstall_windows_login_item_selective,
    windows_hkcu_run_value_name,
};
use patmat::sys_windows::{
    WINDOWS_TO_UNIX_EPOCH_100NS, WindowsAceType, WindowsDaclAce, audit_owner_only_dacl,
    build_owner_only_sddl, derive_windows_mutex_name, derive_windows_pipe_name,
    windows_user_dirs_from_env,
};
use patmat::transport_windows::{
    WindowsPipePeerObservation, WindowsPipeSecurityConfig, evaluate_windows_pipe_peer,
    validate_windows_pipe_name,
};
use patmat::windows_auth::{
    WIN32_ERROR_ACCESS_DENIED, WIN32_ERROR_CANCELLED, WIN32_ERROR_LOGON_FAILURE,
    WIN32_ERROR_NOT_LOGGED_ON, WIN32_ERROR_TIMEOUT, WindowsAuthOutcome, WindowsProcessSnapshot,
    build_windows_desktop_plan, classify_credui_win32_error, derive_windows_cli_binding,
    derive_windows_cli_binding_with_launcher, evaluate_windows_auth_outcome,
    format_windows_console_label, infer_console_anchor_pid_from_ancestry,
    is_verified_patmat_cmd_launcher, is_windows_binding_alive, operation_requires_independent_auth,
    verify_windows_binding_matches, wait_for_auth_helper_child, windows_desktop_client_specs,
};
use patmat_core::VERSION;
use patmat_core::bundle::{
    BUNDLE_MANIFEST_FILENAME, BUNDLE_MANIFEST_SCHEMA_VERSION, BundleCheckKind, BundleFileEntry,
    BundleManifest, validate_launcher_content,
};
use patmat_core::error::ErrorCode;
use patmat_core::ids::hex;
use patmat_core::service::{LoginItemState, ServiceManagerKind, TargetPlatform};
use patmat_proto::ManagementScope;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const TEST_USER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";
const OTHER_USER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1002";

fn patmat_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

/// Build a minimal syntactically valid PE32/PE32+ header with arbitrary COFF `machine` field.
fn make_pe_header(machine: u16) -> Vec<u8> {
    let mut pe = vec![0u8; 256];
    pe[0] = b'M';
    pe[1] = b'Z';
    let pe_off: u32 = 0x80;
    pe[0x3c..0x40].copy_from_slice(&pe_off.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    // Optional header magic (PE32+ = 0x020b)
    pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
    pe
}

fn build_windows_staged_bundle(
    root: &Path,
    version: &str,
    binary_bytes: &[u8],
    launcher_override: Option<&str>,
) {
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("mods/patmat")).unwrap();

    let launcher_bytes = match launcher_override {
        Some(custom) => custom.as_bytes().to_vec(),
        None => {
            let real_cmd = fs::read_to_string(repo_root().join("scripts/patmat.cmd")).unwrap();
            real_cmd
                .replace(
                    &format!("PATMAT_VERSION={VERSION}"),
                    &format!("PATMAT_VERSION={version}"),
                )
                .replace(&format!("VERSION={VERSION}"), &format!("VERSION={version}"))
                .into_bytes()
        }
    };

    let files: Vec<(&str, Vec<u8>, &str, bool)> = vec![
        ("bin/patmat.cmd", launcher_bytes, "0755", true),
        ("bin/patmat-rs.exe", binary_bytes.to_vec(), "0755", true),
        ("SKILL.md", b"# pat-mat skill\n".to_vec(), "0644", false),
        (
            "mods/patmat/main.js",
            b"// patmat cards mod\n".to_vec(),
            "0644",
            false,
        ),
        (
            "mods/patmat/mod.json",
            br#"{"id":"patmat","version":"0.1.0"}"#.to_vec(),
            "0644",
            false,
        ),
    ];

    let mut manifest_entries = Vec::new();
    for (rel, data, mode, executable) in files {
        let full = root.join(rel);
        fs::write(&full, &data).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let octal = u32::from_str_radix(mode, 8).unwrap();
            fs::set_permissions(&full, fs::Permissions::from_mode(octal)).unwrap();
        }
        manifest_entries.push(BundleFileEntry {
            path: rel.to_string(),
            sha256: sha256_bytes(&data),
            size_bytes: data.len() as u64,
            mode: mode.to_string(),
            executable,
            required: true,
        });
    }

    let manifest = BundleManifest {
        schema_version: BUNDLE_MANIFEST_SCHEMA_VERSION,
        patmat_version: version.to_string(),
        target: TargetPlatform::WindowsX64,
        os: TargetPlatform::WindowsX64.os().to_string(),
        arch: TargetPlatform::WindowsX64.arch().to_string(),
        launcher_path: TargetPlatform::WindowsX64.launcher_rel_path().to_string(),
        binary_path: TargetPlatform::WindowsX64.binary_rel_path().to_string(),
        git_commit: Some("deadbeef".to_string()),
        files: manifest_entries,
    };
    let manifest_path = root.join(BUNDLE_MANIFEST_FILENAME);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o644)).unwrap();
    }
}

fn run_verify_bundle_cli(
    staged_dir: &Path,
    expected_version: &str,
    archive_and_sums: Option<(&Path, &Path)>,
) -> (bool, Value) {
    let mut cmd = Command::new(patmat_bin());
    cmd.args([
        "install",
        "--verify-bundle",
        staged_dir.to_str().unwrap(),
        "--target",
        "windows-x64",
        "--expected-version",
        expected_version,
        "--json",
    ]);
    if let Some((archive, sums)) = archive_and_sums {
        cmd.args([
            "--archive",
            archive.to_str().unwrap(),
            "--checksums",
            sums.to_str().unwrap(),
        ]);
    }
    let out = cmd
        .output()
        .expect("spawn patmat-rs install --verify-bundle");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "expected JSON from install --verify-bundle (exit={:?}): {e}\nstdout={stdout}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.success(), parsed)
}

fn sample_win_snap(
    pid: u32,
    ppid: u32,
    secs_after_epoch: u64,
    session_id: u32,
    console_host_pid: Option<u32>,
    exe: &str,
) -> WindowsProcessSnapshot {
    WindowsProcessSnapshot {
        pid,
        ppid,
        creation_time_100ns: WINDOWS_TO_UNIX_EPOCH_100NS + secs_after_epoch * 10_000_000,
        session_id,
        console_host_pid,
        has_interactive_console: console_host_pid.is_some(),
        user_sid: TEST_USER_SID.to_string(),
        canonical_executable: PathBuf::from(exe),
    }
}

// =============================================================================
// 1. Windows x64 Standalone Release Bundle 6-Point Verification (Compiled CLI)
// =============================================================================

#[test]
fn windows_x64_release_bundle_six_point_verification_and_negatives() {
    let tmp = TempDir::new().unwrap();
    let pe_x64 = make_pe_header(0x8664);

    // 1. Valid Windows x64 bundle + matching archive SHA256SUMS passes ALL 6 checks.
    let staged_ok = tmp.path().join("staged-ok");
    build_windows_staged_bundle(&staged_ok, VERSION, &pe_x64, None);
    let archive = tmp
        .path()
        .join(TargetPlatform::WindowsX64.archive_filename(VERSION));
    fs::write(&archive, b"PK\x03\x04mock-windows-x64-release-bundle").unwrap();
    let archive_sha = sha256_bytes(&fs::read(&archive).unwrap());
    let sums = tmp.path().join("SHA256SUMS");
    fs::write(
        &sums,
        format!(
            "{archive_sha}  {}\n",
            TargetPlatform::WindowsX64.archive_filename(VERSION)
        ),
    )
    .unwrap();

    let (ok, doc) = run_verify_bundle_cli(&staged_ok, VERSION, Some((&archive, &sums)));
    assert!(ok, "valid windows-x64 bundle must pass: {doc}");
    assert_eq!(doc["ok"], true);
    let report = &doc["data"];
    assert_eq!(report["ok"], true);
    assert_eq!(report["target"], "windows-x64");
    assert_eq!(report["checks"].as_array().unwrap().len(), 6);
    for check in report["checks"].as_array().unwrap() {
        assert_eq!(check["ok"], true, "check failed: {check}");
    }

    // 2. Archive SHA-256 tamper fails Integrity.
    let bad_archive = tmp
        .path()
        .join(TargetPlatform::WindowsX64.archive_filename(VERSION));
    fs::write(&bad_archive, b"PK\x03\x04TAMPERED-ARCHIVE").unwrap();
    let (ok, doc) = run_verify_bundle_cli(&staged_ok, VERSION, Some((&bad_archive, &sums)));
    assert!(!ok);
    assert!(
        doc["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == BundleCheckKind::Integrity.as_str())
    );

    // 3. Staged file tamper fails Integrity.
    let staged_tamper = tmp.path().join("staged-tamper");
    build_windows_staged_bundle(&staged_tamper, VERSION, &pe_x64, None);
    fs::write(staged_tamper.join("SKILL.md"), "tampered").unwrap();
    let (ok, doc) = run_verify_bundle_cli(&staged_tamper, VERSION, None);
    assert!(!ok);
    assert!(
        doc["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == BundleCheckKind::Integrity.as_str())
    );

    // 4. Wrong architectures (PE32 x86, PE ARM64, Mach-O arm64, ELF64 x64) all fail Architecture.
    let pe_x86 = make_pe_header(0x014c);
    let pe_arm64 = make_pe_header(0xaa64);
    let macho_arm64 = vec![0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01, 0, 0, 0, 0];
    let mut elf_x64 = vec![0u8; 24];
    elf_x64[0..4].copy_from_slice(b"\x7fELF");
    elf_x64[4] = 2;
    elf_x64[5] = 1;
    elf_x64[18..20].copy_from_slice(&62u16.to_le_bytes());

    for (label, bytes) in [
        ("pe-x86", pe_x86),
        ("pe-arm64", pe_arm64),
        ("macho-arm64", macho_arm64),
        ("elf-x64", elf_x64),
    ] {
        let dir = tmp.path().join(format!("staged-bad-arch-{label}"));
        build_windows_staged_bundle(&dir, VERSION, &bytes, None);
        let (ok, doc) = run_verify_bundle_cli(&dir, VERSION, None);
        assert!(!ok, "{label} must fail architecture verification");
        assert!(
            doc["data"]["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["check"] == BundleCheckKind::Architecture.as_str()),
            "{label} expected Architecture error, got {doc}"
        );
    }

    // 5. Expected version mismatch fails Version.
    let (ok, doc) = run_verify_bundle_cli(&staged_ok, "9.9.9", None);
    assert!(!ok);
    assert!(
        doc["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == BundleCheckKind::Version.as_str())
    );

    // 6. Malformed launcher (missing patmat-rs.exe / capability) fails Launcher.
    let staged_bad_launcher = tmp.path().join("staged-bad-launcher");
    build_windows_staged_bundle(
        &staged_bad_launcher,
        VERSION,
        &pe_x64,
        Some("@echo off\r\necho broken\r\n"),
    );
    let (ok, doc) = run_verify_bundle_cli(&staged_bad_launcher, VERSION, None);
    assert!(!ok);
    assert!(
        doc["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == BundleCheckKind::Launcher.as_str())
    );

    // 7. Missing required file fails Manifest.
    let staged_missing = tmp.path().join("staged-missing");
    build_windows_staged_bundle(&staged_missing, VERSION, &pe_x64, None);
    fs::remove_file(staged_missing.join("mods/patmat/mod.json")).unwrap();
    let (ok, doc) = run_verify_bundle_cli(&staged_missing, VERSION, None);
    assert!(!ok);
    assert!(
        doc["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == BundleCheckKind::Manifest.as_str())
    );

    // 8. Unmanifested executable in staged bundle fails Manifest.
    let staged_extra = tmp.path().join("staged-extra");
    build_windows_staged_bundle(&staged_extra, VERSION, &pe_x64, None);
    fs::write(staged_extra.join("bin/sneaky.exe"), &pe_x64).unwrap();
    let (ok, doc) = run_verify_bundle_cli(&staged_extra, VERSION, None);
    assert!(!ok);
    assert!(
        doc["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == BundleCheckKind::Manifest.as_str())
    );

    // 9. Symlink inside staged bundle fails Permissions (POSIX check).
    #[cfg(unix)]
    {
        let staged_sym = tmp.path().join("staged-symlink");
        build_windows_staged_bundle(&staged_sym, VERSION, &pe_x64, None);
        std::os::unix::fs::symlink(staged_sym.join("SKILL.md"), staged_sym.join("link.txt"))
            .unwrap();
        let (ok, doc) = run_verify_bundle_cli(&staged_sym, VERSION, None);
        assert!(!ok);
        assert!(
            doc["data"]["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["check"] == BundleCheckKind::Permissions.as_str())
        );
    }
}

// =============================================================================
// 2. Windows Per-User Login Startup Item & Selective Ownership Guard
// =============================================================================

#[test]
fn windows_login_startup_item_lifecycle_passive_probe_and_selective_ownership_guard() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("Users").join("Alice");
    let startup_dir = tmp.path().join("Startup");
    let install_root = tmp.path().join("pat-mat-A");
    let exe_a = install_root.join("bin").join("patmat-rs.exe");
    let foreign_root = tmp.path().join("pat-mat-B");
    let exe_b = foreign_root.join("bin").join("patmat-rs.exe");

    // 1. Plan targets WindowsX64 + WindowsLoginItem with standard per-user Startup path.
    let exe_a_str = exe_a.to_string_lossy().into_owned();
    let plan = build_windows_service_install_plan(&install_root, &exe_a_str, &home, None, true);
    assert_eq!(plan.platform, TargetPlatform::WindowsX64);
    assert_eq!(plan.service_manager, ServiceManagerKind::WindowsLoginItem);
    assert!(plan.unit_path.contains("Start Menu"));
    assert!(plan.unit_path.ends_with("patmat-daemon.cmd"));
    assert!(plan.unit_preview.contains("--login-autostart"));

    let unit_path = resolve_windows_login_unit_path(&home, Some(&startup_dir));
    assert_eq!(unit_path, startup_dir.join("patmat-daemon.cmd"));

    // 2. Passive zero-wake probe on absent dir returns NotInstalled and creates ZERO files/dirs.
    let absent = probe_windows_login_item_readonly(&unit_path);
    assert_eq!(absent.state, LoginItemState::NotInstalled);
    assert!(!absent.enabled);
    assert!(!startup_dir.exists());

    // 3. Install ownership-tagged startup item -> probe sees Enabled.
    let installed =
        install_windows_login_item(&unit_path, &install_root, &exe_a_str, true).unwrap();
    assert_eq!(
        installed.install_id,
        compute_windows_install_id(&install_root)
    );
    let active = probe_windows_login_item_readonly(&unit_path);
    assert_eq!(active.state, LoginItemState::Enabled);
    assert!(active.enabled);
    let raw = fs::read_to_string(&unit_path).unwrap();
    let parsed = parse_windows_login_item(&raw);
    assert!(parsed.managed);
    assert_eq!(
        parsed.install_id.as_deref(),
        Some(installed.install_id.as_str())
    );
    assert!(!parsed.has_unsafe_restart_loop);

    // 4. Uninstall from a DIFFERENT installation (B) MUST preserve installation A's startup item!
    let foreign_outcome =
        uninstall_windows_login_item_selective(&unit_path, &foreign_root, &exe_b, None).unwrap();
    assert!(matches!(
        foreign_outcome,
        WindowsLoginItemRemovalDecision::PreserveForeignOrModified { .. }
    ));
    assert!(
        unit_path.is_file(),
        "foreign uninstall must never delete install A's item"
    );

    // 5. User-modified startup item (even with our install ID) MUST be preserved on uninstall!
    fs::write(&unit_path, format!("{raw}\r\nREM user custom tweak\r\n")).unwrap();
    let mod_outcome = uninstall_windows_login_item_selective(
        &unit_path,
        &install_root,
        &exe_a,
        Some(&installed.content_sha256),
    )
    .unwrap();
    assert!(matches!(
        mod_outcome,
        WindowsLoginItemRemovalDecision::PreserveForeignOrModified { .. }
    ));
    assert!(unit_path.is_file(), "user-modified item must be preserved");

    // 6. Restart loop in startup script is passively flagged Degraded.
    fs::write(&unit_path, format!("{raw}\r\n:loop\r\ngoto loop\r\n")).unwrap();
    let degraded = probe_windows_login_item_readonly(&unit_path);
    assert_eq!(degraded.state, LoginItemState::Degraded);
    assert!(!degraded.restart_on_failure_only);

    // 7. Re-install clean owned item -> uninstall by owning install A removes it cleanly!
    let refreshed =
        install_windows_login_item(&unit_path, &install_root, &exe_a_str, true).unwrap();
    let owned_outcome = uninstall_windows_login_item_selective(
        &unit_path,
        &install_root,
        &exe_a,
        Some(&refreshed.content_sha256),
    )
    .unwrap();
    assert!(matches!(
        owned_outcome,
        WindowsLoginItemRemovalDecision::RemoveOwned { .. }
    ));
    assert!(!unit_path.exists());

    // 8. Disabled startup item reports Disabled passively.
    let disabled_cmd = render_windows_login_item_cmd(&install_root, &exe_a_str, false).unwrap();
    fs::write(&unit_path, disabled_cmd).unwrap();
    let disabled = probe_windows_login_item_readonly(&unit_path);
    assert_eq!(disabled.state, LoginItemState::Disabled);
    assert!(!disabled.enabled);

    // 9. Unmanaged startup script (has --login-autostart but no patmat ownership marker) reports
    //    Unmanaged, while arbitrary custom script without --login-autostart reports Degraded; BOTH
    //    are preserved on uninstall!
    fs::write(
        &unit_path,
        "@echo off\r\nstart \"\" /B \"C:\\custom\\patmat-rs.exe\" daemon run --login-autostart\r\n",
    )
    .unwrap();
    let unmanaged = probe_windows_login_item_readonly(&unit_path);
    assert_eq!(unmanaged.state, LoginItemState::Unmanaged);
    let eval_unmanaged =
        evaluate_windows_login_item_removal(&unit_path, &install_root, &exe_a, None);
    assert!(matches!(
        eval_unmanaged,
        WindowsLoginItemRemovalDecision::PreserveForeignOrModified { .. }
    ));

    fs::write(&unit_path, "@echo off\r\necho custom-user-startup\r\n").unwrap();
    let custom_degraded = probe_windows_login_item_readonly(&unit_path);
    assert_eq!(custom_degraded.state, LoginItemState::Degraded);
    let eval_custom = evaluate_windows_login_item_removal(&unit_path, &install_root, &exe_a, None);
    assert!(matches!(
        eval_custom,
        WindowsLoginItemRemovalDecision::PreserveForeignOrModified { .. }
    ));

    // 10. HKCU Run ownership guard removes ONLY exact owned Run value.
    let run_name_a = windows_hkcu_run_value_name(&install_root);
    let run_data_a = format!("\"{}\" daemon run --login-autostart", exe_a.display());
    assert_eq!(
        evaluate_hkcu_run_value_removal(&run_name_a, &run_data_a, &install_root, &exe_a),
        WindowsHkcuRunDecision::RemoveOwned
    );
    assert!(matches!(
        evaluate_hkcu_run_value_removal(&run_name_a, &run_data_a, &foreign_root, &exe_b),
        WindowsHkcuRunDecision::Preserve { .. }
    ));
    assert!(matches!(
        evaluate_hkcu_run_value_removal(
            "OneDrive",
            r#""C:\Program Files\OneDrive.exe""#,
            &install_root,
            &exe_a
        ),
        WindowsHkcuRunDecision::Preserve { .. }
    ));
}

// =============================================================================
// 3. Windows Protected Local Transport, Owner-Only DACL & Wake Mutex Naming
// =============================================================================

#[test]
fn windows_protected_transport_owner_dacl_and_peer_verification_fail_closed() {
    // 1. Windows user dirs resolver honors APPDATA / LOCALAPPDATA / USERPROFILE.
    let dirs = windows_user_dirs_from_env(
        Some(r"C:\Users\Alice"),
        Some(r"C:\Users\Alice\AppData\Roaming"),
        Some(r"C:\Users\Alice\AppData\Local"),
    )
    .unwrap();
    assert!(dirs.config_dir.ends_with("patmat"));
    assert!(dirs.state_dir.ends_with("state"));
    assert!(dirs.runtime_dir.ends_with("run"));

    // 2. Owner-only SDDL generation & validation.
    let sddl = build_owner_only_sddl(TEST_USER_SID).unwrap();
    assert_eq!(sddl, format!("D:P(A;;GA;;;{TEST_USER_SID})(A;;GA;;;SY)"));
    assert!(
        build_owner_only_sddl("S-1-1-0").is_err(),
        "Everyone SID forbidden"
    );
    assert!(
        build_owner_only_sddl("S-1-5-32-545").is_err(),
        "Users SID forbidden"
    );
    assert!(build_owner_only_sddl("not-a-sid").is_err());

    // 3. Owner-only DACL audit accepts strict protected owner+SYSTEM DACL.
    let strict_aces = vec![
        WindowsDaclAce {
            ace_type: WindowsAceType::Allow,
            trustee_sid: TEST_USER_SID.into(),
            access_mask: 0x001F_01FF,
        },
        WindowsDaclAce {
            ace_type: WindowsAceType::Allow,
            trustee_sid: "S-1-5-18".into(),
            access_mask: 0x001F_01FF,
        },
    ];
    assert!(audit_owner_only_dacl(TEST_USER_SID, TEST_USER_SID, true, &strict_aces).ok);

    // Unprotected (inherited) DACL rejected.
    assert!(!audit_owner_only_dacl(TEST_USER_SID, TEST_USER_SID, false, &strict_aces).ok);
    // Foreign owner rejected.
    assert!(!audit_owner_only_dacl(OTHER_USER_SID, TEST_USER_SID, true, &strict_aces).ok);
    // Broad / foreign trustees rejected.
    for bad_trustee in [
        "S-1-1-0",
        "S-1-5-32-545",
        "S-1-5-11",
        "S-1-5-7",
        OTHER_USER_SID,
    ] {
        let mut bad_aces = strict_aces.clone();
        bad_aces.push(WindowsDaclAce {
            ace_type: WindowsAceType::Allow,
            trustee_sid: bad_trustee.into(),
            access_mask: 0x0012_0089,
        });
        assert!(
            !audit_owner_only_dacl(TEST_USER_SID, TEST_USER_SID, true, &bad_aces).ok,
            "trustee {bad_trustee} must be rejected"
        );
    }

    // 4. Named Pipe security config & peer SID/PID verification.
    let sock_a = Path::new(r"C:\Users\Alice\AppData\Local\patmat\run\patmatd.sock");
    let cfg = WindowsPipeSecurityConfig::for_endpoint(sock_a, TEST_USER_SID).unwrap();
    assert!(cfg.reject_remote_clients);
    assert!(cfg.first_instance_exclusive);
    assert!(cfg.pipe_name.starts_with(r"\\.\pipe\patmat-"));
    assert_eq!(
        cfg.pipe_name,
        derive_windows_pipe_name(sock_a, TEST_USER_SID)
    );
    assert_ne!(
        derive_windows_pipe_name(sock_a, TEST_USER_SID),
        derive_windows_pipe_name(sock_a, OTHER_USER_SID)
    );
    assert!(validate_windows_pipe_name(r"\\remotehost\pipe\patmat-deadbeef").is_err());
    assert!(validate_windows_pipe_name(r"\\.\pipe\not-patmat").is_err());

    let verified = evaluate_windows_pipe_peer(
        &cfg,
        &WindowsPipePeerObservation {
            peer_pid: Some(4321),
            peer_user_sid: Some(TEST_USER_SID.into()),
            is_local_connection: true,
        },
    )
    .unwrap();
    assert_eq!(verified.pid, 4321);
    assert_eq!(verified.user_sid, TEST_USER_SID);

    for bad_obs in [
        WindowsPipePeerObservation {
            peer_pid: Some(4321),
            peer_user_sid: Some(OTHER_USER_SID.into()),
            is_local_connection: true,
        },
        WindowsPipePeerObservation {
            peer_pid: Some(4321),
            peer_user_sid: Some(TEST_USER_SID.into()),
            is_local_connection: false,
        },
        WindowsPipePeerObservation {
            peer_pid: None,
            peer_user_sid: Some(TEST_USER_SID.into()),
            is_local_connection: true,
        },
        WindowsPipePeerObservation {
            peer_pid: Some(4321),
            peer_user_sid: None,
            is_local_connection: true,
        },
    ] {
        let err = evaluate_windows_pipe_peer(&cfg, &bad_obs).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
    }

    // 5. Per-user single-instance wake Mutex naming is deterministic & isolated per user/path.
    let lock_a = Path::new(r"C:\Users\Alice\AppData\Local\patmat\state\spawn.lock");
    let m1 = derive_windows_mutex_name(lock_a, TEST_USER_SID);
    let m2 = derive_windows_mutex_name(lock_a, OTHER_USER_SID);
    assert!(m1.starts_with(r"Local\patmat-lock-"));
    assert_ne!(m1, m2);
}

// =============================================================================
// 4. Windows Native Auth Fail-Closed & Caller-Instance Binding Matrix
// =============================================================================

#[test]
fn windows_native_auth_fail_closed_and_caller_instance_binding_security_matrix() {
    // 1. CredUI Win32 error classification.
    assert_eq!(
        classify_credui_win32_error(WIN32_ERROR_CANCELLED),
        WindowsAuthOutcome::Cancelled
    );
    assert_eq!(
        classify_credui_win32_error(WIN32_ERROR_TIMEOUT),
        WindowsAuthOutcome::TimedOut
    );
    assert!(matches!(
        classify_credui_win32_error(WIN32_ERROR_LOGON_FAILURE),
        WindowsAuthOutcome::CredentialsInvalid { .. }
    ));
    assert!(matches!(
        classify_credui_win32_error(WIN32_ERROR_NOT_LOGGED_ON),
        WindowsAuthOutcome::NonInteractiveSession { .. }
    ));
    assert!(matches!(
        classify_credui_win32_error(WIN32_ERROR_ACCESS_DENIED),
        WindowsAuthOutcome::NonInteractiveSession { .. }
    ));
    assert!(matches!(
        classify_credui_win32_error(99999),
        WindowsAuthOutcome::Unavailable { .. }
    ));

    // 2. Auth outcome evaluator ONLY permits ApprovedVerifiedCurrentUser; fails closed on everything else.
    assert!(
        evaluate_windows_auth_outcome(&WindowsAuthOutcome::ApprovedVerifiedCurrentUser, "send")
            .is_ok()
    );
    for denied in [
        WindowsAuthOutcome::Cancelled,
        WindowsAuthOutcome::TimedOut,
        WindowsAuthOutcome::NonInteractiveSession {
            detail: "Session 0".into(),
        },
        WindowsAuthOutcome::WrongUserAccount,
        WindowsAuthOutcome::CredentialsInvalid {
            detail: "invalid password".into(),
        },
        WindowsAuthOutcome::Unavailable {
            detail: "CredUI unavailable".into(),
        },
    ] {
        let err = evaluate_windows_auth_outcome(&denied, "send").unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
    }

    // 3. pair / upgrade / revoke ALWAYS require independent auth.
    for op in [
        "pair",
        "upgrade",
        "revoke",
        "manage_pair",
        "manage_upgrade",
        "manage_revoke",
    ] {
        assert!(
            operation_requires_independent_auth(op),
            "{op} must require independent auth"
        );
    }
    assert!(!operation_requires_independent_auth("list_agents"));
    assert!(!operation_requires_independent_auth("peek_agent"));

    // 4. Caller-instance binding matrix.
    let shell_parent = sample_win_snap(
        1000,
        500,
        100,
        1,
        Some(500),
        r"C:\Program Files\PowerShell\7\pwsh.exe",
    );
    let cli_peer = sample_win_snap(
        2000,
        1000,
        110,
        1,
        Some(500),
        r"C:\Users\Alice\AppData\Local\patmat\bin\patmat-rs.exe",
    );
    let console_label = format_windows_console_label(1, 500);
    let binding = derive_windows_cli_binding(
        &cli_peer,
        &shell_parent,
        TEST_USER_SID,
        Some(&console_label),
        false,
    )
    .expect("interactive pwsh parent must bind");
    assert_eq!(binding.bound_pid, 1000);
    assert!(verify_windows_binding_matches(&binding, &binding).is_ok());
    assert!(is_windows_binding_alive(
        &binding,
        Some(&shell_parent),
        TEST_USER_SID
    ));

    // a) Unbindable headless / Session 0 / background process -> Err (forces fallback to per-op auth).
    let session0_parent =
        sample_win_snap(1000, 4, 100, 0, None, r"C:\Windows\System32\svchost.exe");
    let session0_peer = sample_win_snap(2000, 1000, 110, 0, None, r"C:\patmat\patmat-rs.exe");
    assert!(
        derive_windows_cli_binding(&session0_peer, &session0_parent, TEST_USER_SID, None, false)
            .is_err()
    );

    // b) Required client console label missing -> rejected (cannot bind without verifiable console).
    assert!(
        derive_windows_cli_binding(&cli_peer, &shell_parent, TEST_USER_SID, None, true).is_err()
    );

    // c) Env-copy into another terminal (console label mismatch vs kernel console) -> rejected.
    let stolen_label = format_windows_console_label(1, 999);
    assert!(
        derive_windows_cli_binding(
            &cli_peer,
            &shell_parent,
            TEST_USER_SID,
            Some(&stolen_label),
            true
        )
        .is_err()
    );

    // c2) Sub-agent process (launched by an agent CLI child rather than the bound interactive shell)
    //     gets a different bound parent PID & executable -> MUST NOT inherit management session!
    let subagent_host = sample_win_snap(
        1800,
        1000,
        118,
        1,
        Some(500),
        r"C:\Users\Alice\AppData\Roaming\npm\claude.exe",
    );
    let subagent_peer = sample_win_snap(
        2200,
        1800,
        125,
        1,
        Some(500),
        r"C:\Users\Alice\AppData\Local\patmat\bin\patmat-rs.exe",
    );
    let subagent_binding = derive_windows_cli_binding(
        &subagent_peer,
        &subagent_host,
        TEST_USER_SID,
        Some(&console_label),
        true,
    )
    .unwrap();
    assert!(verify_windows_binding_matches(&binding, &subagent_binding).is_err());

    // d) Child process / subshell inside the same console -> different bound PID -> DOES NOT inherit!
    let subshell = sample_win_snap(
        1500,
        1000,
        115,
        1,
        Some(500),
        r"C:\Program Files\PowerShell\7\pwsh.exe",
    );
    let child_peer = sample_win_snap(
        2100,
        1500,
        120,
        1,
        Some(500),
        r"C:\Users\Alice\AppData\Local\patmat\bin\patmat-rs.exe",
    );
    let subshell_binding = derive_windows_cli_binding(
        &child_peer,
        &subshell,
        TEST_USER_SID,
        Some(&console_label),
        false,
    )
    .unwrap();
    assert!(verify_windows_binding_matches(&binding, &subshell_binding).is_err());

    // e) Reopened terminal (new console host + new shell PID + new creation time) -> DOES NOT inherit!
    let reopened_shell = sample_win_snap(
        3000,
        800,
        200,
        1,
        Some(800),
        r"C:\Program Files\PowerShell\7\pwsh.exe",
    );
    let reopened_peer = sample_win_snap(
        3001,
        3000,
        205,
        1,
        Some(800),
        r"C:\Users\Alice\AppData\Local\patmat\bin\patmat-rs.exe",
    );
    let reopened_label = format_windows_console_label(1, 800);
    let reopened_binding = derive_windows_cli_binding(
        &reopened_peer,
        &reopened_shell,
        TEST_USER_SID,
        Some(&reopened_label),
        false,
    )
    .unwrap();
    assert!(verify_windows_binding_matches(&binding, &reopened_binding).is_err());

    // f) PID reuse (same PID, later creation_time_100ns) -> binding immediately invalid!
    let reused_pid = sample_win_snap(
        1000,
        500,
        999,
        1,
        Some(500),
        r"C:\Program Files\PowerShell\7\pwsh.exe",
    );
    assert!(!is_windows_binding_alive(
        &binding,
        Some(&reused_pid),
        TEST_USER_SID
    ));

    // g) Executable swap on same PID -> invalid!
    let swapped_exe = sample_win_snap(1000, 500, 100, 1, Some(500), r"C:\Windows\System32\cmd.exe");
    assert!(!is_windows_binding_alive(
        &binding,
        Some(&swapped_exe),
        TEST_USER_SID
    ));

    // h) Foreign user SID -> invalid!
    assert!(!is_windows_binding_alive(
        &binding,
        Some(&shell_parent),
        OTHER_USER_SID
    ));

    // i) Headless/GUI Session>0 ancestry (explorer.exe only, no real console host) -> None!
    assert_eq!(
        infer_console_anchor_pid_from_ancestry(
            1,
            &[
                (
                    2000,
                    1,
                    PathBuf::from(r"C:\Users\Alice\AppData\Local\patmat\bin\patmat-rs.exe"),
                ),
                (900, 1, PathBuf::from(r"C:\Windows\explorer.exe")),
            ],
        ),
        None
    );
    assert_eq!(
        infer_console_anchor_pid_from_ancestry(
            1,
            &[
                (
                    2000,
                    1,
                    PathBuf::from(r"C:\Users\Alice\AppData\Local\patmat\bin\patmat-rs.exe"),
                ),
                (
                    1000,
                    1,
                    PathBuf::from(r"C:\Program Files\PowerShell\7\pwsh.exe")
                ),
                (500, 1, PathBuf::from(r"C:\Windows\System32\conhost.exe")),
            ],
        ),
        Some(500)
    );

    // j) Client console label mismatch rejected even when require_client_label=false.
    assert!(
        derive_windows_cli_binding(
            &cli_peer,
            &shell_parent,
            TEST_USER_SID,
            Some(&stolen_label),
            false
        )
        .is_err()
    );

    // k) Verified transient `cmd.exe /c <patmat.cmd>` unwraps cleanly onto stable `pwsh.exe`,
    //    preserving continuous CLI sessions across commands while rejecting subshells & sub-agents!
    let cmd_launcher_1 = sample_win_snap(
        1900,
        1000,
        108,
        1,
        Some(500),
        r"C:\Windows\System32\cmd.exe",
    );
    let peer_via_cmd_1 = sample_win_snap(
        2010,
        1900,
        110,
        1,
        Some(500),
        r"C:\Users\Alice\AppData\Local\patmat\bin\patmat-rs.exe",
    );
    let cmdline_start = r#"C:\Windows\System32\cmd.exe /c ""C:\Users\Alice\AppData\Local\patmat\bin\patmat.cmd" manage session start""#;
    let cmd_binding_1 = derive_windows_cli_binding_with_launcher(
        &peer_via_cmd_1,
        &cmd_launcher_1,
        Some(cmdline_start),
        Some(&shell_parent),
        TEST_USER_SID,
        Some(&console_label),
        true,
    )
    .expect("verified patmat.cmd launcher must unwrap onto pwsh parent");
    assert_eq!(cmd_binding_1.bound_pid, 1000);
    assert!(verify_windows_binding_matches(&binding, &cmd_binding_1).is_ok());

    let cmd_launcher_2 = sample_win_snap(
        1950,
        1000,
        115,
        1,
        Some(500),
        r"C:\Windows\System32\cmd.exe",
    );
    let peer_via_cmd_2 = sample_win_snap(
        2020,
        1950,
        116,
        1,
        Some(500),
        r"C:\Users\Alice\AppData\Local\patmat\bin\patmat-rs.exe",
    );
    let cmdline_who = r#"C:\Windows\System32\cmd.exe /c "C:\Users\Alice\AppData\Local\patmat\bin\patmat.cmd" manage who"#;
    let cmd_binding_2 = derive_windows_cli_binding_with_launcher(
        &peer_via_cmd_2,
        &cmd_launcher_2,
        Some(cmdline_who),
        Some(&shell_parent),
        TEST_USER_SID,
        Some(&console_label),
        true,
    )
    .unwrap();
    assert!(verify_windows_binding_matches(&cmd_binding_1, &cmd_binding_2).is_ok());

    // Interactive cmd.exe subshell (no `/c patmat.cmd`) MUST NOT unwrap onto pwsh!
    let interactive_cmd_subshell = sample_win_snap(
        1550,
        1000,
        114,
        1,
        Some(500),
        r"C:\Windows\System32\cmd.exe",
    );
    let subshell_cmd_peer = sample_win_snap(
        2150,
        1550,
        118,
        1,
        Some(500),
        r"C:\Users\Alice\AppData\Local\patmat\bin\patmat-rs.exe",
    );
    let interactive_cmd_binding = derive_windows_cli_binding_with_launcher(
        &subshell_cmd_peer,
        &interactive_cmd_subshell,
        Some(r"C:\Windows\System32\cmd.exe"),
        Some(&shell_parent),
        TEST_USER_SID,
        Some(&console_label),
        true,
    )
    .unwrap();
    assert_eq!(interactive_cmd_binding.bound_pid, 1550);
    assert!(verify_windows_binding_matches(&cmd_binding_1, &interactive_cmd_binding).is_err());

    // Chained or `/k` cmd.exe commands are never unwrapped.
    assert!(!is_verified_patmat_cmd_launcher(
        Path::new(r"C:\Users\Alice\AppData\Local\patmat\bin\patmat-rs.exe"),
        Path::new(r"C:\Windows\System32\cmd.exe"),
        r#"C:\Windows\System32\cmd.exe /c "C:\Users\Alice\AppData\Local\patmat\bin\patmat.cmd" && whoami"#,
    ));

    // l) Isolated CredUI helper timeout terminates & reaps child cleanly (zero orphan dialog/thread).
    #[cfg(unix)]
    let slow_child = Command::new("/bin/sleep")
        .arg("30")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn sleep");
    #[cfg(windows)]
    let slow_child = Command::new("cmd.exe")
        .args(["/c", "ping", "-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn ping");
    assert_eq!(
        wait_for_auth_helper_child(slow_child, std::time::Duration::from_millis(120)),
        WindowsAuthOutcome::TimedOut
    );
}

// =============================================================================
// 5. Windows Desktop Client Plans & Selective Setup
// =============================================================================

#[test]
fn windows_desktop_client_plans_config_isolation_zero_credentials_and_pending_status() {
    let tmp = TempDir::new().unwrap();
    let user_profile = tmp.path().join("Users").join("Alice");
    let appdata = user_profile.join("AppData").join("Roaming");
    let local_appdata = user_profile.join("AppData").join("Local");
    let program_files = tmp.path().join("ProgramFiles");
    let exe_path = local_appdata
        .join("patmat")
        .join("bin")
        .join("patmat-rs.exe");

    // Seed existing Claude Desktop dedicated config with unrelated MCP server.
    let claude_cfg = appdata.join("Claude").join("claude_desktop_config.json");
    fs::create_dir_all(claude_cfg.parent().unwrap()).unwrap();
    fs::write(
        &claude_cfg,
        r#"{"mcpServers":{"filesystem":{"command":"npx","args":["@modelcontextprotocol/server-filesystem"]}}}"#,
    )
    .unwrap();

    // Seed existing Antigravity & Codex shared configs with unrelated settings.
    let agy_cfg = user_profile
        .join(".gemini")
        .join("antigravity")
        .join("mcp_config.json");
    fs::create_dir_all(agy_cfg.parent().unwrap()).unwrap();
    fs::write(
        &agy_cfg,
        r#"{"mcpServers":{"github":{"command":"npx","args":["@mcp/github"]}}}"#,
    )
    .unwrap();

    let codex_cfg = user_profile.join(".codex").join("config.toml");
    fs::create_dir_all(codex_cfg.parent().unwrap()).unwrap();
    fs::write(
        &codex_cfg,
        "model = \"o3\"\n\n[mcp_servers.docs]\ncommand = \"docs-mcp\"\n",
    )
    .unwrap();

    // Verify specs cover all 4 desktop clients with Windows paths.
    let specs =
        windows_desktop_client_specs(&user_profile, &appdata, &local_appdata, &program_files);
    assert_eq!(specs.len(), 4);

    // 1. Default Windows plan (no isolation proof overrides):
    //    - Claude dedicated: auto_write_allowed=true, backup_required=true, unrelated preserved, PendingPairing
    //    - Antigravity & Codex shared: BlockedIsolationFailure, auto_write_allowed=false
    //    - DeepSeek: InAppSettingsOnly, entry_path=None, auto_write_allowed=false, PendingPairing
    //    - Zero credentials anywhere!
    let empty_pairings: HashMap<String, DesktopPairingSnapshot> = HashMap::new();
    let empty_proofs: HashMap<String, IsolationProofResult> = HashMap::new();
    let report = build_windows_desktop_plan(
        &user_profile,
        &appdata,
        &local_appdata,
        &program_files,
        &exe_path,
        &empty_pairings,
        &empty_proofs,
    );
    assert!(report.zero_credentials_in_plan);
    assert!(report.zero_credentials_in_configs);
    assert_eq!(report.summary.total_clients, 4);
    assert_eq!(report.summary.blocked_isolation_clients, 2);
    assert_eq!(report.summary.verified_clients, 0);

    let claude = report
        .clients
        .iter()
        .find(|c| c.client_id == "claude-desktop")
        .unwrap();
    assert_eq!(
        claude.config.isolation_kind,
        DesktopIsolationKind::DesktopDedicated
    );
    assert!(claude.config.backup_required);
    assert!(claude.config.auto_write_allowed);
    assert!(!claude.config.plan_contains_credentials);
    assert!(
        claude
            .config
            .preserved_unrelated_entries
            .iter()
            .any(|e| e == "filesystem")
    );
    assert_eq!(
        claude.verification_status,
        DesktopVerificationStatus::PendingPairing
    );
    assert!(!claude.complete);

    for shared_id in ["antigravity-desktop", "codex-desktop"] {
        let c = report
            .clients
            .iter()
            .find(|c| c.client_id == shared_id)
            .unwrap();
        assert_eq!(c.config.isolation_kind, DesktopIsolationKind::SharedWithCli);
        assert!(!c.config.auto_write_allowed);
        assert_eq!(
            c.verification_status,
            DesktopVerificationStatus::BlockedIsolationFailure
        );
        assert!(!c.complete);
    }

    let deepseek = report
        .clients
        .iter()
        .find(|c| c.client_id == "deepseek-desktop")
        .unwrap();
    assert_eq!(
        deepseek.config.isolation_kind,
        DesktopIsolationKind::InAppSettingsOnly
    );
    assert!(deepseek.config.entry_path.is_none());
    assert!(!deepseek.config.auto_write_allowed);
    assert!(deepseek.pairing.provenance_ambiguous);
    assert!(!deepseek.complete);

    // 2. With explicit isolation proof for Antigravity + Codex AND Claude paired but NOT yet
    //    connectivity-verified -> Claude is STILL pending (never falsely marked complete!).
    let mut proofs = HashMap::new();
    proofs.insert(
        "antigravity-desktop".to_string(),
        IsolationProofResult::Proven {
            detail: "verified Windows Antigravity CLI process isolation".to_string(),
        },
    );
    proofs.insert(
        "codex-desktop".to_string(),
        IsolationProofResult::Proven {
            detail: "verified Windows Codex CLI process isolation".to_string(),
        },
    );
    let mut pairings = HashMap::new();
    pairings.insert(
        "claude-desktop".to_string(),
        DesktopPairingSnapshot {
            management_scope: ManagementScope::Full,
            app_path: Some(r"C:\Users\Alice\AppData\Local\AnthropicClaude\claude.exe".into()),
            paired_at: 1000,
            revoked_at: None,
            scope_upgraded_at: Some(1000),
            last_used_at: None,
            active_connections: 0,
            provenance_ambiguous: false,
            ambiguity_reason: None,
        },
    );
    let report2 = build_windows_desktop_plan(
        &user_profile,
        &appdata,
        &local_appdata,
        &program_files,
        &exe_path,
        &pairings,
        &proofs,
    );
    assert_eq!(report2.summary.blocked_isolation_clients, 0);
    let claude2 = report2
        .clients
        .iter()
        .find(|c| c.client_id == "claude-desktop")
        .unwrap();
    assert_eq!(claude2.pairing.state, DesktopPairingState::PairedFull);
    assert!(!claude2.connectivity_verified);
    assert!(
        !claude2.complete,
        "must stay pending until connected & verified"
    );

    let agy2 = report2
        .clients
        .iter()
        .find(|c| c.client_id == "antigravity-desktop")
        .unwrap();
    assert!(agy2.config.auto_write_allowed);
    assert!(
        agy2.config
            .preserved_unrelated_entries
            .iter()
            .any(|e| e == "github")
    );
    assert_eq!(
        agy2.verification_status,
        DesktopVerificationStatus::PendingPairing
    );

    let codex2 = report2
        .clients
        .iter()
        .find(|c| c.client_id == "codex-desktop")
        .unwrap();
    assert!(codex2.config.auto_write_allowed);
    assert!(
        codex2
            .config
            .preserved_unrelated_entries
            .iter()
            .any(|e| e == "docs")
    );
    assert_eq!(
        codex2.verification_status,
        DesktopVerificationStatus::PendingPairing
    );
}

// =============================================================================
// 6. Static Contract Checks for Windows Installer, Launcher, Packager & CI
// =============================================================================

#[test]
fn windows_installer_and_ci_artifacts_static_contract_checks() {
    let root = repo_root();

    // 1. Real scripts/patmat.cmd passes patmat-core Windows launcher validation.
    let cmd_launcher = fs::read_to_string(root.join("scripts/patmat.cmd")).unwrap();
    validate_launcher_content(TargetPlatform::WindowsX64, &cmd_launcher, VERSION)
        .expect("scripts/patmat.cmd must pass validate_launcher_content");
    assert!(cmd_launcher.contains("patmat-rs.exe"));
    assert!(cmd_launcher.contains("zero-write-dry-run-v1"));

    // 2. install.ps1 contract: flags, env vars, 6-point verification, rollback, non-destructive upgrade.
    let install_ps1 = fs::read_to_string(root.join("install.ps1")).unwrap();
    for required_token in [
        "[switch]$DryRun",
        "[switch]$Json",
        "[switch]$FromSource",
        "[switch]$NoLoginAutostart",
        "[switch]$PauseOldQueue",
        "[string[]]$Desktop",
        "PATMAT_REF",
        "PATMAT_HOME",
        "PATMAT_RELEASE_BASE_URL",
        "PATMAT_RELEASE_VERSION",
        "SHA256SUMS",
        "bundle-manifest.json",
        "0x8664",
        "--verify-bundle",
        "ReparsePoint",
        "path traversal",
        "patmat-rs.exe",
        ".patmat-win-stage-",
        "daemon status",
        "daemon stop --reason restart-handoff",
        "daemon start",
        "pull --ff-only",
        "checkout --detach",
    ] {
        assert!(
            install_ps1.contains(required_token),
            "install.ps1 missing required contract token: {required_token}"
        );
    }
    assert!(
        !install_ps1.contains("checkout --force"),
        "install.ps1 must never run destructive `git checkout --force`"
    );

    // 3. scripts/package-windows-bundle.ps1 contract.
    let pkg_ps1 = fs::read_to_string(root.join("scripts/package-windows-bundle.ps1")).unwrap();
    for required_token in [
        "windows-x64",
        "bundle-manifest.json",
        "SHA256SUMS",
        "0x8664",
        "--verify-bundle",
        "patmat.cmd",
        "patmat-rs.exe",
    ] {
        assert!(
            pkg_ps1.contains(required_token),
            "package-windows-bundle.ps1 missing required token: {required_token}"
        );
    }

    // 4. Dedicated Windows x64 CI workflow contract.
    let ci_yml = fs::read_to_string(root.join(".github/workflows/windows-x64.yml")).unwrap();
    for required_token in [
        "windows-latest",
        "x86_64-pc-windows-msvc",
        "cargo clippy",
        "windows_platform_integration",
        "package-windows-bundle.ps1",
        "install.ps1",
        "-DryRun",
        "$statusExit -ne 4",
        "state -ne \"stopped\"",
    ] {
        assert!(
            ci_yml.contains(required_token),
            ".github/workflows/windows-x64.yml missing required token: {required_token}"
        );
    }
}

// =============================================================================
// 6b. Windows File Identity, Reparse-Point Rejection, DACL & Constant-Time Auth
// =============================================================================

#[test]
fn windows_file_identity_contract_and_constant_time_credential_compare() {
    use patmat_core::transport::constant_time_eq_bytes;
    use patmat_core::windows_file_identity::{
        WIN32_FILE_ATTRIBUTE_DIRECTORY, WIN32_FILE_ATTRIBUTE_REPARSE_POINT, WIN32_FILE_TYPE_DISK,
        WIN32_FULL_SHARE_MODE, WIN32_INSPECT_OPEN_FLAGS, WindowsFileIdKind, WindowsFileIdentity,
        WindowsIdentityError, WindowsObjectKind, is_file_id_info_fallback_error,
        validate_windows_handle_attributes, verify_identity_matches,
    };

    // 1. Open/share flags cover full rename-safe sharing and backup+no-reparse inspection.
    assert_eq!(WIN32_FULL_SHARE_MODE, 0x0000_0007);
    assert_eq!(WIN32_INSPECT_OPEN_FLAGS, 0x0220_0000);

    // 2. Identity constructors reject all-zero IDs and distinguish 128-bit vs 64-bit sources.
    assert_eq!(WindowsFileIdentity::from_file_id_128(0, [0u8; 16]), None);
    assert_eq!(WindowsFileIdentity::from_file_index_64(0, 0, 0), None);
    let id128 = WindowsFileIdentity::from_file_id_128(
        0x1122_3344_5566_7788,
        [9, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
    )
    .unwrap();
    let id64 = WindowsFileIdentity::from_file_index_64(0x5566_7788, 0, 9).unwrap();
    assert_eq!(id128.kind, WindowsFileIdKind::FileId128);
    assert_eq!(id64.kind, WindowsFileIdKind::FileIndex64);
    assert!(verify_identity_matches(id128, id128).is_ok());
    assert!(matches!(
        verify_identity_matches(id128, id64),
        Err(WindowsIdentityError::IdentityMismatch { .. })
    ));

    // 3. Attribute & handle type validator rejects reparse points, kind mismatches, and devices.
    assert!(
        validate_windows_handle_attributes(
            WindowsObjectKind::Directory,
            WIN32_FILE_ATTRIBUTE_DIRECTORY,
            WIN32_FILE_TYPE_DISK,
        )
        .is_ok()
    );
    assert!(matches!(
        validate_windows_handle_attributes(
            WindowsObjectKind::Directory,
            WIN32_FILE_ATTRIBUTE_DIRECTORY | WIN32_FILE_ATTRIBUTE_REPARSE_POINT,
            WIN32_FILE_TYPE_DISK,
        ),
        Err(WindowsIdentityError::ReparsePoint)
    ));
    assert!(matches!(
        validate_windows_handle_attributes(
            WindowsObjectKind::RegularFile,
            WIN32_FILE_ATTRIBUTE_REPARSE_POINT,
            WIN32_FILE_TYPE_DISK,
        ),
        Err(WindowsIdentityError::ReparsePoint)
    ));
    assert!(matches!(
        validate_windows_handle_attributes(
            WindowsObjectKind::RegularFile,
            WIN32_FILE_ATTRIBUTE_DIRECTORY,
            WIN32_FILE_TYPE_DISK,
        ),
        Err(WindowsIdentityError::WrongObjectKind { .. })
    ));
    assert!(matches!(
        validate_windows_handle_attributes(WindowsObjectKind::RegularFile, 0x80, 0x0003),
        Err(WindowsIdentityError::WrongObjectKind { .. })
    ));

    // 4. FileIdInfo fallback only permits unsupported-API error codes, never AccessDenied.
    assert!(is_file_id_info_fallback_error(1));
    assert!(is_file_id_info_fallback_error(50));
    assert!(is_file_id_info_fallback_error(87));
    assert!(!is_file_id_info_fallback_error(5));
    assert!(!is_file_id_info_fallback_error(32));

    // 5. Constant-time credential equality check behaves accurately across byte differences.
    let cred_a = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let cred_a2 = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let cred_b = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab";
    assert!(constant_time_eq_bytes(cred_a, cred_a2));
    assert!(!constant_time_eq_bytes(cred_a, cred_b));
    assert!(!constant_time_eq_bytes(cred_a, &cred_a[..63]));
}

#[cfg(windows)]
#[test]
fn windows_native_identity_junction_store_reconcile_and_dacl_fail_closed() {
    use patmat::sys_windows::{
        apply_owner_only_dacl, create_private_dir_new_windows, create_private_file_new_windows,
        verify_owner_only_path,
    };
    use patmat_core::windows_file_identity::{
        WindowsIdentityError, inspect_dir_identity, inspect_file_handle_identity,
        inspect_regular_file_identity, open_regular_file_no_reparse,
        remove_empty_dir_if_identity_matches, remove_regular_file_if_identity_matches,
        verify_dir_identity, verify_regular_file_identity,
    };

    let tmp = TempDir::new().unwrap();

    // 1. Directory & file identity stay stable across child rename (even when dir mtime changes),
    //    and fail closed on replacement or NTFS junction.
    let creds_dir = tmp.path().join("creds");
    fs::create_dir(&creds_dir).unwrap();
    let dir_info = inspect_dir_identity(&creds_dir).unwrap();

    let tok = creds_dir.join("claude-desktop.token");
    let prev = creds_dir.join(".claude-desktop.prev");
    fs::write(&tok, "1111111111111111111111111111111111111111111111111111111111111111\n")
        .unwrap();
    let tok_info = inspect_regular_file_identity(&tok).unwrap();

    fs::rename(&tok, &prev).unwrap();
    verify_dir_identity(&creds_dir, dir_info.identity)
        .expect("normal child rename must preserve directory identity");
    verify_regular_file_identity(&prev, tok_info.identity)
        .expect("same-directory rename must preserve regular file identity");

    // Replacing backup file changes identity and blocks handle-pinned unlink.
    let kept_old = tmp.path().join("kept-old-backup");
    fs::rename(&prev, &kept_old).unwrap();
    fs::write(&prev, "DECOY_BACKUP").unwrap();
    assert!(matches!(
        verify_regular_file_identity(&prev, tok_info.identity),
        Err(WindowsIdentityError::IdentityMismatch { .. })
    ));
    assert!(matches!(
        remove_regular_file_if_identity_matches(&prev, Some(tok_info.identity)),
        Err(WindowsIdentityError::IdentityMismatch { .. })
    ));
    assert_eq!(fs::read_to_string(&prev).unwrap(), "DECOY_BACKUP");

    // NTFS directory junction (unprivileged `mklink /J`) must be rejected as ReparsePoint.
    let victim_dir = tmp.path().join("victim-dir");
    fs::create_dir(&victim_dir).unwrap();
    let victim_tok = victim_dir.join("claude-desktop.token");
    fs::write(&victim_tok, "VICTIM_TOKEN_KEEP\n").unwrap();
    let junction = tmp.path().join("junction-creds");
    let mklink = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junction.to_str().unwrap(),
            victim_dir.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cmd mklink /J");
    assert!(
        mklink.status.success(),
        "mklink /J failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mklink.stdout),
        String::from_utf8_lossy(&mklink.stderr)
    );
    assert!(matches!(
        inspect_dir_identity(&junction),
        Err(WindowsIdentityError::ReparsePoint)
    ));
    assert!(matches!(
        inspect_regular_file_identity(&junction),
        Err(WindowsIdentityError::ReparsePoint)
    ));
    assert!(matches!(
        open_regular_file_no_reparse(&junction),
        Err(WindowsIdentityError::ReparsePoint)
    ));
    assert!(matches!(
        remove_empty_dir_if_identity_matches(&junction, dir_info.identity),
        Err(WindowsIdentityError::ReparsePoint)
    ));
    assert!(
        verify_owner_only_path(&junction, "auth").is_err(),
        "verify_owner_only_path must reject NTFS junction"
    );

    // 2. Store credential reconciliation works natively on Windows and refuses junctions.
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let tok_active = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let tok_stale = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let hash_active = patmat_store::sha256_bytes(tok_active.as_bytes());
    {
        let mut store = patmat_store::Store::open(&state_dir, 1_000).unwrap();
        store
            .upsert_management_client(
                "claude-desktop",
                "desktop",
                "Claude Desktop",
                r#"{"version":2}"#,
                &hash_active,
                1_000,
            )
            .unwrap();
        let junction_err = store
            .reconcile_management_credentials(&junction)
            .expect_err("store reconcile must refuse junction credentials_dir");
        assert_eq!(junction_err.code, ErrorCode::StoreFailure);
        assert_eq!(
            fs::read_to_string(&victim_tok).unwrap(),
            "VICTIM_TOKEN_KEEP\n"
        );
    }
    let state_creds = state_dir.join("credentials");
    fs::create_dir_all(&state_creds).unwrap();
    fs::write(
        state_creds.join("claude-desktop.token"),
        format!("{tok_stale}\n"),
    )
    .unwrap();
    fs::write(
        state_creds.join(".claude-desktop.prev"),
        format!("{tok_active}\n"),
    )
    .unwrap();
    fs::write(
        state_creds.join(".claude-desktop.stray.tmp"),
        format!("{tok_stale}\n"),
    )
    .unwrap();
    {
        let _store = patmat_store::Store::open(&state_dir, 2_000).unwrap();
    }
    assert_eq!(
        fs::read_to_string(state_creds.join("claude-desktop.token"))
            .unwrap()
            .trim(),
        tok_active
    );
    assert!(!state_creds.join(".claude-desktop.prev").exists());
    assert!(!state_creds.join(".claude-desktop.stray.tmp").exists());

    // 3. Private dir & file creation enforces verified owner-only DACL, and broadened ACL fails closed.
    let priv_dir = tmp.path().join("private-dir");
    create_private_dir_new_windows(&priv_dir).unwrap();
    apply_owner_only_dacl(&priv_dir).unwrap();
    verify_owner_only_path(&priv_dir, "install").unwrap();

    let priv_file = priv_dir.join("secret.tmp");
    let file = create_private_file_new_windows(&priv_file).unwrap();
    let handle_info = inspect_file_handle_identity(&file).unwrap();
    apply_owner_only_dacl(&priv_file).unwrap();
    verify_owner_only_path(&priv_file, "install").unwrap();
    verify_regular_file_identity(&priv_file, handle_info.identity).unwrap();
    drop(file);

    let icacls = Command::new("icacls")
        .args([priv_file.to_str().unwrap(), "/grant", "*S-1-1-0:R"])
        .output();
    if let Ok(out) = icacls {
        if out.status.success() {
            let audit_err = verify_owner_only_path(&priv_file, "install")
                .expect_err("Everyone-readable private file must fail DACL verification");
            assert_eq!(audit_err.code, ErrorCode::AuthDenied);
        }
    }

    let _ = fs::remove_dir(&junction);
}

// =============================================================================
// 7. Sandboxed Compiled `patmat-rs` End-to-End Lifecycle & Management Tests
// =============================================================================

#[cfg(feature = "test-support")]
mod sandbox_e2e {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, Instant};

    use serde_json::json;

    struct IsolatedDaemonSandbox {
        _tmp: TempDir,
        home: PathBuf,
        config_dir: PathBuf,
        state_dir: PathBuf,
        runtime_dir: PathBuf,
        socket_path: PathBuf,
        service_dir: PathBuf,
    }

    impl IsolatedDaemonSandbox {
        fn new() -> Self {
            let tmp = TempDir::new().unwrap();
            let home = tmp.path().join("home");
            let config_dir = tmp.path().join("cfg");
            let state_dir = tmp.path().join("state");
            let runtime_dir = tmp.path().join("run");
            let socket_path = runtime_dir.join("patmatd.sock");
            let service_dir = tmp.path().join("startup");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&config_dir).unwrap();
            fs::create_dir_all(&state_dir).unwrap();
            fs::create_dir_all(&runtime_dir).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                for d in [&config_dir, &state_dir, &runtime_dir] {
                    fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
                }
            }
            Self {
                _tmp: tmp,
                home,
                config_dir,
                state_dir,
                runtime_dir,
                socket_path,
                service_dir,
            }
        }

        fn cmd(&self, args: &[&str]) -> Command {
            let mut c = Command::new(patmat_bin());
            c.args(args);
            c.env("HOME", &self.home);
            #[cfg(windows)]
            {
                c.env("USERPROFILE", &self.home);
                c.env("APPDATA", self.home.join("AppData").join("Roaming"));
                c.env("LOCALAPPDATA", self.home.join("AppData").join("Local"));
            }
            c.env("PATMAT_TEST_MODE", "1");
            c.env("PATMAT_CONFIG_DIR", &self.config_dir);
            c.env("PATMAT_STATE_DIR", &self.state_dir);
            c.env("PATMAT_INSTALL_STATE_DIR", &self.state_dir);
            c.env("PATMAT_RUNTIME_DIR", &self.runtime_dir);
            c.env("PATMAT_SOCKET", &self.socket_path);
            c.env("PATMAT_SERVICE_DIR", &self.service_dir);
            c.env_remove("HERDR_ENV");
            c.env_remove("HC_TERMINAL_ID");
            c.env_remove("PATMAT_LOGIN_SESSION_ID");
            c
        }

        fn run_json(&self, args: &[&str], extra_env: &[(&str, &str)]) -> (bool, Value) {
            let mut c = self.cmd(args);
            for (k, v) in extra_env {
                c.env(k, v);
            }
            let out = c.output().expect("run patmat-rs");
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let val: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
                panic!(
                    "expected JSON for {:?} (exit={:?}): {e}\nstdout={stdout}\nstderr={}",
                    args,
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr)
                )
            });
            (out.status.success(), val)
        }

        fn stop_daemon_best_effort(&self) {
            let _ = self.cmd(&["daemon", "stop", "--json"]).output();
        }
    }

    impl Drop for IsolatedDaemonSandbox {
        fn drop(&mut self) {
            self.stop_daemon_best_effort();
        }
    }

    #[test]
    fn daemon_lifecycle_passive_zero_wake_concurrent_wake_manual_stop_and_restart_handoff() {
        let sb = IsolatedDaemonSandbox::new();

        // 1. Passive zero-wake: `daemon status --json` and `doctor --no-start --json` NEVER wake daemon.
        //    When stopped, `daemon status --json` returns exit 4 (`daemon_unavailable`) with `running: false`.
        let (ok_status, status_doc) = sb.run_json(&["daemon", "status", "--json"], &[]);
        assert!(
            !ok_status,
            "stopped daemon status reports non-zero exit (daemon_unavailable)"
        );
        assert_eq!(status_doc["error"]["code"], "daemon_unavailable");
        assert_eq!(status_doc["data"]["state"], "stopped");
        assert_eq!(status_doc["data"]["running"], false);
        assert!(
            !sb.socket_path.exists(),
            "passive status must not start daemon"
        );

        let (_ok_doc, doctor_doc) = sb.run_json(&["doctor", "--no-start", "--json"], &[]);
        assert!(
            doctor_doc.is_object(),
            "doctor --no-start --json must return structured report"
        );
        assert!(
            !sb.socket_path.exists(),
            "doctor --no-start must not start daemon"
        );

        // 2. Reject `--yes` bypass everywhere in `patmat manage`.
        let yes_out = sb
            .cmd(&["manage", "who", "--yes"])
            .output()
            .expect("run manage --yes");
        assert!(!yes_out.status.success());
        let yes_err = String::from_utf8_lossy(&yes_out.stderr);
        assert!(
            yes_err.contains("--yes"),
            "expected explicit --yes rejection, got: {yes_err}"
        );

        // 3. Concurrent wake race (4 threads starting daemon simultaneously) -> EXACTLY 1 PID!
        let barrier = Arc::new(Barrier::new(4));
        let bin = patmat_bin();
        let home = sb.home.clone();
        let cfg = sb.config_dir.clone();
        let state = sb.state_dir.clone();
        let run_dir = sb.runtime_dir.clone();
        let sock = sb.socket_path.clone();
        let svc_dir = sb.service_dir.clone();

        let mut handles = Vec::new();
        for _ in 0..4 {
            let b = Arc::clone(&barrier);
            let bin = bin.clone();
            let home = home.clone();
            let cfg = cfg.clone();
            let state = state.clone();
            let run_dir = run_dir.clone();
            let sock = sock.clone();
            let svc_dir = svc_dir.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                let mut c = Command::new(&bin);
                c.args(["daemon", "start", "--json"])
                    .env("HOME", &home)
                    .env("PATMAT_TEST_MODE", "1")
                    .env("PATMAT_CONFIG_DIR", &cfg)
                    .env("PATMAT_STATE_DIR", &state)
                    .env("PATMAT_INSTALL_STATE_DIR", &state)
                    .env("PATMAT_RUNTIME_DIR", &run_dir)
                    .env("PATMAT_SOCKET", &sock)
                    .env("PATMAT_SERVICE_DIR", &svc_dir)
                    .env("PATMAT_LOGIN_SESSION_ID", "winlogon:00000001:0000aaaa");
                #[cfg(windows)]
                {
                    c.env("USERPROFILE", &home);
                    c.env("APPDATA", home.join("AppData").join("Roaming"));
                    c.env("LOCALAPPDATA", home.join("AppData").join("Local"));
                }
                let out = c.output().expect("concurrent daemon start");
                let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
                let doc: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
                    panic!(
                        "concurrent start invalid JSON (exit={:?}): {e}\nstdout={stdout}\nstderr={}",
                        out.status.code(),
                        String::from_utf8_lossy(&out.stderr)
                    )
                });
                assert!(out.status.success(), "concurrent start failed: {doc}");
                doc["data"]["pid"].as_u64().expect("daemon pid")
            }));
        }
        let pids: Vec<u64> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(pids[0] > 0);
        for p in &pids {
            assert_eq!(
                *p, pids[0],
                "concurrent wake must converge to single daemon PID: {pids:?}"
            );
        }
        let first_pid = pids[0];

        // 4. Restart / upgrade handoff cleanly transitions to a new daemon PID.
        let (ok_restart, restart_doc) = sb.run_json(
            &["daemon", "restart", "--json"],
            &[("PATMAT_LOGIN_SESSION_ID", "winlogon:00000001:0000aaaa")],
        );
        assert!(ok_restart, "daemon restart failed: {restart_doc}");
        let second_pid = restart_doc["data"]["pid"].as_u64().expect("restarted pid");
        assert_ne!(
            second_pid, first_pid,
            "restart handoff must start a fresh daemon PID"
        );

        // 5. Manual stop suppresses login-autostart relaunch in the SAME Windows logon session!
        let (ok_stop, stop_doc) = sb.run_json(
            &["daemon", "stop", "--json"],
            &[("PATMAT_LOGIN_SESSION_ID", "winlogon:00000001:0000aaaa")],
        );
        assert!(ok_stop, "daemon stop failed: {stop_doc}");

        let suppressed = sb
            .cmd(&["daemon", "run", "--login-autostart"])
            .env("PATMAT_LOGIN_SESSION_ID", "winlogon:00000001:0000aaaa")
            .output()
            .expect("run suppressed login-autostart");
        assert!(
            suppressed.status.success(),
            "same-session login-autostart after manual stop must exit 0 immediately"
        );
        let (_, after_suppressed) = sb.run_json(&["daemon", "status", "--json"], &[]);
        assert_eq!(
            after_suppressed["data"]["running"], false,
            "manual stop must prevent immediate login-autostart relaunch in same session"
        );

        // 6. Simulated Windows re-login (new AuthenticationId LUID) allows login-autostart to wake!
        let mut child = sb
            .cmd(&["daemon", "run", "--login-autostart"])
            .env("PATMAT_LOGIN_SESSION_ID", "winlogon:00000001:0000bbbb")
            .spawn()
            .expect("spawn re-login autostart daemon");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut woke = false;
        while Instant::now() < deadline {
            let (_, st) = sb.run_json(&["daemon", "status", "--json"], &[]);
            if st["data"]["running"] == true {
                woke = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            woke,
            "new Windows logon session must allow login-autostart wake"
        );
        sb.stop_daemon_best_effort();
        let _ = child.wait();
    }

    /// Full upgrade preservation, active-work uninstall pause, reinstall queue-resume gate,
    /// explicit purge, and auth fail-closed verification against the compiled `patmat-rs` binary.
    #[cfg(unix)]
    #[test]
    fn upgrade_preserves_data_uninstall_active_work_gate_reinstall_queue_gate_and_auth_negatives() {
        use std::os::unix::fs::PermissionsExt;

        let sb = IsolatedDaemonSandbox::new();

        // Create an isolated fake repo root inside TempDir so `install`/`uninstall` never touch
        // the real repo or real user HOME.
        let repo = sb._tmp.path().join("fake-pat-mat");
        fs::create_dir_all(repo.join("scripts")).unwrap();
        fs::create_dir_all(repo.join("mods/patmat")).unwrap();
        fs::write(
            repo.join("SKILL.md"),
            "---\nname: pat-mat\ndescription: test\n---\n",
        )
        .unwrap();
        let shim = repo.join("scripts/patmat");
        fs::write(&shim, format!("#!/usr/bin/env bash\nVERSION={VERSION}\n")).unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(repo.join("mods/patmat/main.js"), "// cards mod\n").unwrap();
        fs::write(
            repo.join("mods/patmat/mod.json"),
            r#"{"id":"patmat","version":"0.1.0"}"#,
        )
        .unwrap();

        // Seed user personal config + unrelated user setting + long-term card + preset.
        let user_cfg = sb.config_dir.join("config.toml");
        let user_cfg_content = "[retention]\nmessage_ttl_days = 45\n";
        fs::write(&user_cfg, user_cfg_content).unwrap();
        fs::set_permissions(&user_cfg, fs::Permissions::from_mode(0o600)).unwrap();

        let unrelated_claude_md = sb.home.join(".claude/CLAUDE.md");
        fs::create_dir_all(unrelated_claude_md.parent().unwrap()).unwrap();
        fs::write(
            &unrelated_claude_md,
            "# My custom personal instructions\nKeep this untouched!\n",
        )
        .unwrap();

        // Seed store DB with a session, live instance, queued delivery item, and delivery_unknown item.
        let store = patmat_store::Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        let conn = store.connection();
        conn.execute(
            "INSERT INTO workspace_sessions
             (session_id, host, session_name, endpoint, host_generation, last_seen_at)
             VALUES ('ws-1', 'herdr', 'win-test', '/tmp/mock.sock', 'gen-1', 1700000000000)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO instances
             (instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value,
              current_name, first_seen_at, last_seen_at, ended_at)
             VALUES ('inst-1', 'ws-1', 'p1', 'claude', 'pid_start', '1234:100',
                     'worker', 1700000000000, 1700000000000, NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO operations
             (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
             VALUES
             ('op-q-1', 'cli', 'send_message', 'aaa1', 'pending', 'msg-q-1', NULL, 1700000000000, 1700000000000),
             ('op-u-1', 'cli', 'send_message', 'bbb2', 'unknown', 'msg-u-1', NULL, 1700000000001, 1700000000001)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO delivery_queue
             (message_id, operation_id, message_kind, origin_class, from_type, from_id, auth_scope,
              target_host, target_session_id, target_instance_id, target_pane_id, target_address,
              target_display, input_marker, rendered_envelope, subject, state, claim_state,
              attempt_count, created_at, updated_at)
             VALUES
             ('msg-q-1', 'op-q-1', 'send_message', 'management', 'management', 'cli', 'cli_session',
              'herdr', 'ws-1', 'inst-1', 'p1', 'herdr:win-test:p1', 'worker', 'm1', 'queued work',
              'queued', 'queued', 'confirmed_not_sent', 0, 1700000000000, 1700000000000),
             ('msg-u-1', 'op-u-1', 'send_message', 'management', 'management', 'cli', 'cli_session',
              'herdr', 'ws-1', 'inst-1', 'p1', 'herdr:win-test:p1', 'worker', 'm2', 'unknown work',
              'unknown', 'delivery_unknown', 'uncertain_sent', 1, 1700000000001, 1700000000001)",
            [],
        )
        .unwrap();
        drop(store);

        let bin_dir = sb._tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let mock_herdr = bin_dir.join("herdr");
        fs::write(
            &mock_herdr,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'herdr 0.1.0'; exit 0; fi\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&mock_herdr, fs::Permissions::from_mode(0o755)).unwrap();

        let bin_path = patmat_bin();
        let path_with_mock = format!("{}:/usr/bin:/bin", bin_dir.display());
        let install_env = [
            ("PATMAT_SHIM_PATH", shim.to_str().unwrap()),
            ("PATMAT_BIN", bin_path.to_str().unwrap()),
            ("PATH", path_with_mock.as_str()),
        ];

        // 1. Install / Upgrade preserves user config.toml, unrelated CLAUDE.md content, and DB rows.
        let (ok_inst, inst_doc) = sb.run_json(&["install", "--json"], &install_env);
        assert!(ok_inst, "install failed: {inst_doc}");
        assert_eq!(fs::read_to_string(&user_cfg).unwrap(), user_cfg_content);
        assert!(
            fs::read_to_string(&unrelated_claude_md)
                .unwrap()
                .contains("Keep this untouched!")
        );

        // 2. Default `uninstall` PAUSES fail-closed when queued / delivery_unknown work exists!
        let (ok_uninst_paused, paused_doc) = sb.run_json(&["uninstall", "--json"], &install_env);
        assert!(
            !ok_uninst_paused,
            "default uninstall MUST pause when active/queued/delivery_unknown work exists: {paused_doc}"
        );
        assert!(
            user_cfg.is_file(),
            "paused uninstall must preserve personal config"
        );

        // 3. `uninstall --continue-with-active-work` removes installer items while PRESERVING
        //    personal config & state DB, and arms `queue-resume-gate.json`!
        let (ok_uninst_cont, cont_doc) = sb.run_json(
            &["uninstall", "--continue-with-active-work", "--json"],
            &install_env,
        );
        assert!(
            ok_uninst_cont,
            "uninstall --continue-with-active-work failed: {cont_doc}"
        );
        assert_eq!(fs::read_to_string(&user_cfg).unwrap(), user_cfg_content);
        assert!(
            sb.state_dir.join("queue-resume-gate.json").is_file(),
            "queue-resume-gate.json must be armed after uninstall with active work"
        );

        // 4. Reinstall with `--pause-old-queue` keeps gate armed; daemon start MUST NOT auto-resume
        //    until explicit `patmat daemon resume-queue --confirm`, while `delivery_unknown` stays isolated!
        let (ok_reinst, reinst_doc) =
            sb.run_json(&["install", "--pause-old-queue", "--json"], &install_env);
        assert!(ok_reinst, "reinstall failed: {reinst_doc}");

        let (ok_start, start_doc) = sb.run_json(&["daemon", "start", "--json"], &[]);
        assert!(ok_start, "daemon start after reinstall failed: {start_doc}");

        let (ok_dry, dry_doc) =
            sb.run_json(&["daemon", "resume-queue", "--dry-run", "--json"], &[]);
        assert!(ok_dry, "resume-queue --dry-run failed: {dry_doc}");
        assert_eq!(dry_doc["data"]["confirmed"], false, "dry_doc={dry_doc}");
        assert_eq!(dry_doc["data"]["unknown_deliveries_remain_isolated"], true);
        assert_eq!(dry_doc["data"]["isolated_delivery_unknown_count"], 1);
        assert_eq!(dry_doc["data"]["resumed_queued_count"], 1);

        // Without --confirm, resume-queue MUST refuse (exit 2) and keep gate paused.
        let no_confirm = sb
            .cmd(&["daemon", "resume-queue", "--json"])
            .output()
            .expect("resume-queue without confirm");
        assert_eq!(no_confirm.status.code(), Some(2));

        let (ok_confirm, confirm_doc) =
            sb.run_json(&["daemon", "resume-queue", "--confirm", "--json"], &[]);
        assert!(ok_confirm, "resume-queue --confirm failed: {confirm_doc}");
        assert_eq!(
            confirm_doc["data"]["confirmed"], true,
            "confirm_doc={confirm_doc}"
        );
        assert_eq!(
            confirm_doc["data"]["unknown_deliveries_remain_isolated"],
            true
        );
        assert_eq!(confirm_doc["data"]["resumed_queued_count"], 1);
        assert_eq!(confirm_doc["data"]["isolated_delivery_unknown_count"], 1);

        // 5. Management CLI auth fail-closed negatives (deny & timeout via test_auth_policy.json).
        for (mode, expected_msg) in [("deny", "denied"), ("timeout", "timed")] {
            fs::write(
                sb.state_dir.join("test_auth_policy.json"),
                serde_json::to_vec(&json!({ "mode": mode })).unwrap(),
            )
            .unwrap();
            let (ok_who, who_doc) = sb.run_json(&["manage", "who", "--json"], &[]);
            assert!(
                !ok_who,
                "manage who under auth mode={mode} must fail closed: {who_doc}"
            );
            assert_eq!(who_doc["error"]["code"], "auth_denied");
            let msg = who_doc["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            assert!(
                msg.contains(expected_msg) || msg.contains("auth"),
                "unexpected error for mode={mode}: {who_doc}"
            );
        }

        // Approve auth -> `manage who` and `manage tasks` succeed!
        fs::write(
            sb.state_dir.join("test_auth_policy.json"),
            serde_json::to_vec(&json!({ "mode": "approve" })).unwrap(),
        )
        .unwrap();
        let (ok_who, who_doc) = sb.run_json(&["manage", "who", "--json"], &[]);
        assert!(ok_who, "manage who under approved auth failed: {who_doc}");
        let (ok_tasks, tasks_doc) = sb.run_json(&["manage", "tasks", "--json"], &[]);
        assert!(
            ok_tasks,
            "manage tasks under approved auth failed: {tasks_doc}"
        );
        assert!(
            tasks_doc["data"]["tasks"].is_array(),
            "manage tasks must return task inventory: {tasks_doc}"
        );

        // 6. Explicit `--purge-data` requires daemon stopped, then purges personal data cleanly.
        let (ok_purge_running, _) = sb.run_json(
            &[
                "uninstall",
                "--continue-with-active-work",
                "--purge-data",
                "--json",
            ],
            &install_env,
        );
        assert!(
            !ok_purge_running,
            "uninstall --purge-data must fail closed while daemon is running"
        );

        let (ok_stop, _) = sb.run_json(&["daemon", "stop", "--json"], &[]);
        assert!(ok_stop);

        let (ok_purge, purge_doc) = sb.run_json(
            &[
                "uninstall",
                "--continue-with-active-work",
                "--purge-data",
                "--json",
            ],
            &install_env,
        );
        assert!(
            ok_purge,
            "explicit purge after daemon stop failed: {purge_doc}"
        );
        assert!(
            !sb.config_dir.exists(),
            "explicit purge must delete config_dir"
        );
        assert!(
            !sb.state_dir.exists(),
            "explicit purge must delete state_dir"
        );
        assert!(
            unrelated_claude_md.is_file(),
            "explicit purge must NEVER delete user's unrelated CLAUDE.md"
        );
    }

    #[test]
    fn management_cli_thirteen_ops_and_sensitive_ops_enforce_fail_closed_auth_and_reject_yes() {
        let sb = IsolatedDaemonSandbox::new();

        // Start isolated daemon once.
        let (ok_start, start_doc) = sb.run_json(&["daemon", "start", "--json"], &[]);
        assert!(ok_start, "daemon start failed: {start_doc}");

        // 1. Every one of the 13 management CLI operations + pair/upgrade/revoke MUST exist
        //    (`--help` returns exit 0) and MUST reject `--yes` bypass!
        for subcmd in [
            "who",
            "peek",
            "ask",
            "send",
            "start",
            "interrupt",
            "answer",
            "rename",
            "close",
            "tasks",
            "result",
            "cancel",
            "resolve-delivery",
            "pair",
            "upgrade",
            "revoke",
        ] {
            let help = sb
                .cmd(&["manage", subcmd, "--help"])
                .output()
                .expect("run manage --help");
            assert!(
                help.status.success(),
                "manage {subcmd} --help failed: stderr={}",
                String::from_utf8_lossy(&help.stderr)
            );

            let yes = sb
                .cmd(&["manage", subcmd, "--yes"])
                .output()
                .expect("run manage --yes");
            assert!(
                !yes.status.success(),
                "manage {subcmd} --yes MUST be rejected"
            );
        }

        // 2. Under `deny` and `timeout`, `who`, `tasks`, `connections`, and `revoke` all fail
        //    closed with `auth_denied`.
        for mode in ["deny", "timeout"] {
            fs::write(
                sb.state_dir.join("test_auth_policy.json"),
                serde_json::to_vec(&json!({ "mode": mode })).unwrap(),
            )
            .unwrap();
            for args in [
                vec!["manage", "who", "--json"],
                vec!["manage", "tasks", "--json"],
                vec!["manage", "connections", "--json"],
                vec!["manage", "revoke", "claude-desktop", "--json"],
            ] {
                let (ok, doc) = sb.run_json(&args, &[]);
                assert!(!ok, "{args:?} under mode={mode} must fail closed: {doc}");
                assert_eq!(
                    doc["error"]["code"], "auth_denied",
                    "{args:?} under mode={mode}: {doc}"
                );
            }
        }
    }
}
