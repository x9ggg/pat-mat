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
//! 7. Native Windows file/dir identity, rename stability, replacement/junction/symlink rejection,
//!    DACL fail-closed without sensitive bytes on disk, and Windows drive/UNC worktree tests (FIX-03).
//! 8. Native Windows overlapped Named Pipe write `BrokenPipe` vs read EOF and real loopback TCP
//!    peer disconnect probe (`NoData` / `ReadableBytes` / `CleanEof` / `ConnectionReset`) (FIX-16).
//! 9. Native Windows multi-drive/spaced/non-ASCII/case-insensitive `PATH` discovery, live vs exited
//!    process `WaitForSingleObject(handle, 0)` checks, isolated host & `dsh-bridge` child env,
//!    `patmat.cmd` missing `PATMAT_BIN` exit-4 launcher verification, and FIX-21/24/25/28 native
//!    Windows security regression suites (FIX-04, FIX-17, FIX-30).
//! 10. Sandboxed compiled `patmat-rs` lifecycle, install-layer (hostless, skill copy, login item,
//!     shared-config desktop pre-pairing block), loopback HTTP 16-cap/deadline/disconnect, and
//!     Windows relay restriction vs integrity/corrupt-credential tests (`feature = "test-support"`).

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

    // 3. FIX-14 unified registration policy ALWAYS fails closed for shared-CLI clients on Windows,
    //    even if `safe_to_suggest_shared_write` or an override attempts to claim `Proven`.
    assert!(!patmat::desktop::registration::target_os_supports_shared_cli_isolation("windows"));
    assert!(
        !patmat::desktop::registration::evaluate_shared_cli_static_isolation(
            false,
            true,
            Some(true),
        ),
        "Windows shared-CLI isolation policy must fail closed regardless of override"
    );
    assert!(
        !patmat::desktop::registration::evaluate_shared_cli_static_isolation(false, false, None),
        "Windows shared-CLI isolation policy must fail closed by default"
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
        "Remove-Item -LiteralPath \"Env:PATMAT_REF\"",
    ] {
        assert!(
            install_ps1.contains(required_token),
            "install.ps1 missing required contract token: {required_token}"
        );
    }
    assert!(
        !install_ps1
            .contains("$env:PATMAT_REF = if ($null -ne $PinnedRef) { $PinnedRef } else { \"\" }"),
        "install.ps1 must remove Env:PATMAT_REF when unpinned rather than assigning an empty string"
    );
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

    // 4. Dedicated Windows x64 CI workflow contract (FIX-04.6, §1.4 F, & FIX-30).
    let ci_yml = fs::read_to_string(root.join(".github/workflows/windows-x64.yml")).unwrap();
    for required_token in [
        "windows-latest",
        "x86_64-pc-windows-msvc",
        "rustup toolchain install 1.85.0",
        "rustc +1.85.0 --version",
        "cargo +1.85.0 --version",
        "cargo clippy --workspace --lib --bins --locked -- -D warnings",
        "cargo clippy --workspace --lib --bins --all-features --locked -- -D warnings",
        "cargo clippy --package patmat --test windows_platform_integration --locked -- -D warnings",
        "cargo clippy --package patmat --test windows_platform_integration --features test-support --locked -- -D warnings",
        "cargo +1.85.0 check --workspace --lib --bins --locked",
        "cargo +1.85.0 check --workspace --lib --bins --all-features --locked",
        "cargo +1.85.0 check --package patmat --test windows_platform_integration --locked",
        "cargo +1.85.0 check --package patmat --test windows_platform_integration --features test-support --locked",
        "patmat-unit-clippy-",
        "robocopy",
        "/XD",
        "autotests = false",
        "cargo clippy --workspace --tests --locked -- -D warnings",
        "cargo clippy --workspace --tests --all-features --locked -- -D warnings",
        "Remove-Item -LiteralPath $clippyRoot -Recurse -Force",
        "git diff --exit-code -- Cargo.toml Cargo.lock crates/patmat/Cargo.toml",
        "cargo test --workspace --lib --bins --locked",
        "windows_platform_integration",
        "package-windows-bundle.ps1",
        "install.ps1",
        "-DryRun",
        "$LASTEXITCODE",
        "PATMAT_RELEASE_VERSION",
        "$statusExit -ne 4",
        "state -ne \"stopped\"",
        "host_unavailable",
        "-NoLoginAutostart",
        "-SkipPathUpdate",
        "user-custom-startup-edit",
        "service:windows_login_item",
        "service_login_item",
        "Runner is Administrator",
        "herdr.cmd",
    ] {
        assert!(
            ci_yml.contains(required_token),
            ".github/workflows/windows-x64.yml missing required token: {required_token}"
        );
    }
    assert!(
        !ci_yml.contains("-Version 0.1.0"),
        ".github/workflows/windows-x64.yml must derive version dynamically (no hardcoded -Version 0.1.0)"
    );
    assert!(
        !ci_yml.contains("--all-targets --all-features"),
        ".github/workflows/windows-x64.yml must preserve §1.4 F target split on Windows"
    );
    assert!(
        !ci_yml.contains("--all-targets"),
        ".github/workflows/windows-x64.yml must never run Unix `--all-targets` on Windows"
    );

    // 4b. Verify the temp-copy unit-test Clippy step modifies ONLY the temp copy and cleans up in `finally`.
    let temp_clippy_idx = ci_yml
        .find("- name: Windows unit-test clippy")
        .expect("temp-copy unit-test clippy step must exist");
    let temp_clippy_end = ci_yml[temp_clippy_idx..]
        .find("- name: Run Windows Rust unit tests")
        .map(|rel| temp_clippy_idx + rel)
        .expect("Run Windows Rust unit tests step must follow temp-copy unit-test clippy");
    let temp_clippy_block = &ci_yml[temp_clippy_idx..temp_clippy_end];
    for required_in_temp_clippy in [
        "$env:RUNNER_TEMP",
        "patmat-unit-clippy-",
        "\"target\"",
        "\".git\"",
        "$tmpManifest",
        "autotests = false",
        "try {",
        "} finally {",
        "Remove-Item -LiteralPath $clippyRoot -Recurse -Force",
        "Get-FileHash",
        "Cargo.toml",
        "Cargo.lock",
        "crates/patmat/Cargo.toml",
    ] {
        assert!(
            temp_clippy_block.contains(required_in_temp_clippy),
            "temp-copy unit-test clippy block missing `{required_in_temp_clippy}`"
        );
    }

    // 4c. Every external PowerShell command in windows-x64.yml must immediately check $LASTEXITCODE.
    let ci_lines: Vec<&str> = ci_yml.lines().collect();
    let mut i = 0usize;
    let mut checked_external_cmds = 0usize;
    while i < ci_lines.len() {
        let trimmed = ci_lines[i].trim();
        let is_external_cmd = [
            "rustup ",
            "rustc ",
            "cargo ",
            "robocopy ",
            "git ",
            "pwsh ",
            "& pwsh ",
            "& $launcher ",
            "& $stubLauncher ",
        ]
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
            || trimmed.contains("(& cargo ")
            || trimmed.contains("(& pwsh ")
            || trimmed.contains("(& $launcher ")
            || trimmed.contains("(& $stubLauncher ")
            || trimmed.contains("(& \"target/");
        if is_external_cmd && !trimmed.starts_with('#') {
            checked_external_cmds += 1;
            let mut end = i;
            while ci_lines[end].trim_end().ends_with('`') && end + 1 < ci_lines.len() {
                end += 1;
            }
            let mut next = end + 1;
            while next < ci_lines.len() {
                let nt = ci_lines[next].trim();
                if nt.is_empty() || nt.starts_with('#') {
                    next += 1;
                    continue;
                }
                break;
            }
            assert!(
                next < ci_lines.len() && ci_lines[next].contains("$LASTEXITCODE"),
                ".github/workflows/windows-x64.yml line {} runs external command `{trimmed}` without an immediate $LASTEXITCODE check (next statement line {}: `{}`)",
                i + 1,
                next + 1,
                ci_lines.get(next).copied().unwrap_or("<EOF>")
            );
            i = end + 1;
            continue;
        }
        i += 1;
    }
    assert!(
        checked_external_cmds >= 20,
        "expected >=20 checked external commands in windows-x64.yml, found {checked_external_cmds}"
    );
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
        ensure_private_dir_windows, open_private_file_windows, verify_owner_only_path,
    };
    use patmat_core::windows_file_identity::{
        WindowsIdentityError, inspect_dir_identity, inspect_file_handle_identity,
        inspect_regular_file_identity, open_regular_file_no_reparse,
        remove_empty_dir_if_identity_matches, remove_regular_file_if_identity_matches,
        verify_dir_identity, verify_regular_file_identity,
    };
    use std::io::Write;

    let tmp = TempDir::new().unwrap();

    // 1. Directory & file identity stay stable across child rename (even when dir mtime changes),
    //    and fail closed on file/dir replacement, NTFS junction, or Windows symlink.
    let creds_dir = tmp.path().join("creds");
    fs::create_dir(&creds_dir).unwrap();
    let dir_info = inspect_dir_identity(&creds_dir).unwrap();

    let tok = creds_dir.join("claude-desktop.token");
    let prev = creds_dir.join(".claude-desktop.prev");
    fs::write(
        &tok,
        "1111111111111111111111111111111111111111111111111111111111111111\n",
    )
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

    // Replacing the directory itself changes directory identity and blocks identity-checked rmdir.
    let kept_old_dir = tmp.path().join("kept-old-creds-dir");
    fs::rename(&creds_dir, &kept_old_dir).unwrap();
    fs::create_dir(&creds_dir).unwrap();
    assert!(matches!(
        verify_dir_identity(&creds_dir, dir_info.identity),
        Err(WindowsIdentityError::IdentityMismatch { .. })
    ));
    assert!(matches!(
        remove_empty_dir_if_identity_matches(&creds_dir, dir_info.identity),
        Err(WindowsIdentityError::IdentityMismatch { .. })
    ));
    assert!(creds_dir.is_dir(), "replaced directory must not be removed");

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
    assert!(
        ensure_private_dir_windows(&junction).is_err(),
        "ensure_private_dir_windows must reject NTFS junction"
    );
    assert!(
        open_private_file_windows(&junction, false, true, false, false, false).is_err(),
        "open_private_file_windows must reject NTFS junction without writing"
    );

    // When runner privileges permit Windows symlinks (e.g. Developer Mode or CI Admin),
    // verify BOTH file and directory symlinks are rejected fail-closed without touching targets.
    let file_symlink = tmp.path().join("file-symlink.token");
    let created_file_sym = std::os::windows::fs::symlink_file(&victim_tok, &file_symlink).is_ok();
    if created_file_sym {
        assert!(matches!(
            inspect_regular_file_identity(&file_symlink),
            Err(WindowsIdentityError::ReparsePoint)
        ));
        assert!(matches!(
            open_regular_file_no_reparse(&file_symlink),
            Err(WindowsIdentityError::ReparsePoint)
        ));
        assert!(
            verify_owner_only_path(&file_symlink, "auth").is_err(),
            "verify_owner_only_path must reject Windows file symlink"
        );
        let sym_open_err =
            open_private_file_windows(&file_symlink, false, true, false, false, false)
                .expect_err("open_private_file_windows must refuse file symlink");
        assert_eq!(sym_open_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            fs::read_to_string(&victim_tok).unwrap(),
            "VICTIM_TOKEN_KEEP\n"
        );
    }
    let dir_symlink = tmp.path().join("dir-symlink-creds");
    let created_dir_sym = std::os::windows::fs::symlink_dir(&victim_dir, &dir_symlink).is_ok();
    if created_dir_sym {
        assert!(matches!(
            inspect_dir_identity(&dir_symlink),
            Err(WindowsIdentityError::ReparsePoint)
        ));
        assert!(
            verify_owner_only_path(&dir_symlink, "auth").is_err(),
            "verify_owner_only_path must reject Windows dir symlink"
        );
        assert!(
            ensure_private_dir_windows(&dir_symlink).is_err(),
            "ensure_private_dir_windows must reject Windows dir symlink"
        );
    }

    // 2. Store credential reconciliation works natively on Windows and refuses junctions/symlinks.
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
        if created_dir_sym {
            let sym_err = store
                .reconcile_management_credentials(&dir_symlink)
                .expect_err("store reconcile must refuse symlinked credentials_dir");
            assert_eq!(sym_err.code, ErrorCode::StoreFailure);
        }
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

    // 3. Private dir & file creation enforces verified owner-only DACL BEFORE any sensitive bytes
    //    hit disk, and broadened ACL fails closed on both files and directories.
    let priv_dir = tmp.path().join("private-dir");
    create_private_dir_new_windows(&priv_dir).unwrap();
    apply_owner_only_dacl(&priv_dir).unwrap();
    verify_owner_only_path(&priv_dir, "install").unwrap();

    let priv_file = priv_dir.join("secret.tmp");
    let mut file = create_private_file_new_windows(&priv_file).unwrap();
    let handle_info = inspect_file_handle_identity(&file).unwrap();
    assert_eq!(
        fs::metadata(&priv_file).unwrap().len(),
        0,
        "private temp file must stay empty before DACL verification completes"
    );
    apply_owner_only_dacl(&priv_file).unwrap();
    verify_owner_only_path(&priv_file, "install").unwrap();
    verify_regular_file_identity(&priv_file, handle_info.identity).unwrap();
    file.write_all(b"sensitive-only-after-verified-dacl\n")
        .unwrap();
    file.flush().unwrap();
    drop(file);

    let icacls = Command::new("icacls")
        .args([priv_file.to_str().unwrap(), "/grant", "*S-1-1-0:R"])
        .output();
    if icacls.is_ok_and(|out| out.status.success()) {
        let audit_err = verify_owner_only_path(&priv_file, "install")
            .expect_err("Everyone-readable private file must fail DACL verification");
        assert_eq!(audit_err.code, ErrorCode::AuthDenied);
    }

    let open_dir = tmp.path().join("broad-acl-dir");
    fs::create_dir(&open_dir).unwrap();
    let icacls_dir = Command::new("icacls")
        .args([open_dir.to_str().unwrap(), "/grant", "*S-1-1-0:R"])
        .output();
    if icacls_dir.is_ok_and(|out| out.status.success()) {
        let dir_err = ensure_private_dir_windows(&open_dir)
            .expect_err("Everyone-readable dir must fail ensure_private_dir_windows");
        assert_eq!(dir_err.code, ErrorCode::AuthDenied);
    }

    if created_file_sym {
        let _ = fs::remove_file(&file_symlink);
    }
    if created_dir_sym {
        let _ = fs::remove_dir(&dir_symlink);
    }
    let _ = fs::remove_dir(&junction);
}

#[cfg(windows)]
#[test]
fn windows_native_atomic_replace_and_fail_closed_private_dir_and_token_file() {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;

    use patmat::sys_windows::{
        ensure_private_dir_windows, open_private_file_windows, replace_file_atomic_windows,
        verify_owner_only_path,
    };

    let tmp = TempDir::new().unwrap();

    // 1. Private directory created via `ensure_private_dir_windows` has verified owner-only DACL.
    let state_dir = tmp.path().join("state");
    ensure_private_dir_windows(&state_dir).unwrap();
    verify_owner_only_path(&state_dir, "daemon").unwrap();

    // 2. Atomic replace (`MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`)
    //    preserves an existing `queue-resume-gate.json` when replacement fails (never deleting the
    //    target first into a fail-open NotFound window) and atomically swaps when unlocked.
    let gate_path = state_dir.join("queue-resume-gate.json");
    let original_bytes = b"{\"paused\":true,\"max_paused_queue_seq\":42}\n";
    {
        let mut f = open_private_file_windows(&gate_path, false, true, false, true, false).unwrap();
        f.write_all(original_bytes).unwrap();
        f.sync_all().unwrap();
    }
    verify_owner_only_path(&gate_path, "daemon").unwrap();

    let tmp_fail = state_dir.join(".queue-resume-gate.json.tmp.fail");
    {
        let mut f = open_private_file_windows(&tmp_fail, false, true, false, true, false).unwrap();
        f.write_all(b"{\"paused\":false}\n").unwrap();
        f.sync_all().unwrap();
    }
    // Hold an exclusive non-delete-sharing handle so `MoveFileExW` fails without touching target.
    let lock_guard = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&gate_path)
        .unwrap();
    let replace_err = replace_file_atomic_windows(&tmp_fail, &gate_path)
        .expect_err("locked target must fail atomic replace");
    assert!(
        matches!(replace_err.raw_os_error(), Some(32 | 5)),
        "expected ERROR_SHARING_VIOLATION (32) or ERROR_ACCESS_DENIED (5), got: {replace_err}"
    );
    drop(lock_guard);
    let _ = fs::remove_file(&tmp_fail);
    assert_eq!(
        fs::read(&gate_path).unwrap(),
        original_bytes,
        "failed atomic replace must leave existing queue-resume-gate.json intact"
    );

    let tmp_ok = state_dir.join(".queue-resume-gate.json.tmp.ok");
    let updated_bytes = b"{\"paused\":false,\"max_paused_queue_seq\":42}\n";
    {
        let mut f = open_private_file_windows(&tmp_ok, false, true, false, true, false).unwrap();
        f.write_all(updated_bytes).unwrap();
        f.sync_all().unwrap();
    }
    replace_file_atomic_windows(&tmp_ok, &gate_path).unwrap();
    assert!(!tmp_ok.exists());
    assert_eq!(fs::read(&gate_path).unwrap(), updated_bytes);
    verify_owner_only_path(&gate_path, "daemon").unwrap();

    // 3. `open_private_file_windows(..., create_new = true)` used for Windows `dsh` attach-token
    //    files enforces atomic owner-only DACL and fails closed on pre-existing files & junctions.
    let tok_path = state_dir.join("dt-test.tok");
    {
        let mut f = open_private_file_windows(&tok_path, false, true, false, true, false).unwrap();
        f.write_all(b"0123456789abcdef0123456789abcdef").unwrap();
        f.flush().unwrap();
    }
    verify_owner_only_path(&tok_path, "dsh").unwrap();
    let dup_err = open_private_file_windows(&tok_path, false, true, false, true, false)
        .expect_err("pre-existing token file must fail closed");
    assert_eq!(dup_err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(&tok_path).unwrap(),
        b"0123456789abcdef0123456789abcdef"
    );

    let victim_dir = tmp.path().join("tok-junction-target");
    fs::create_dir(&victim_dir).unwrap();
    let tok_junction = state_dir.join("dt-junction.tok");
    let mklink = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            tok_junction.to_str().unwrap(),
            victim_dir.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cmd mklink /J");
    assert!(mklink.status.success(), "mklink /J failed");
    let j_err = open_private_file_windows(&tok_junction, false, true, false, true, false)
        .expect_err("NTFS junction token path must fail closed");
    assert_eq!(j_err.kind(), std::io::ErrorKind::PermissionDenied);
    let _ = fs::remove_dir(&tok_junction);
}

#[cfg(windows)]
#[test]
fn windows_native_worktree_drive_and_unc_normalization_and_overlap() {
    use patmat_core::worktree::{
        ActiveWritePeer, GitPathProbe, TaskWriteMode, WorktreeOverlapKind, detect_root_overlap,
        detect_worktree_conflicts, normalize_lexical_path, resolve_worktree_identity,
    };

    // 1. Drive-letter roots, mixed slashes, dot/parent segments, and UNC share roots.
    assert_eq!(normalize_lexical_path(r"C:\").unwrap(), r"C:\");
    assert_eq!(normalize_lexical_path(r"D:\").unwrap(), r"D:\");
    assert_eq!(
        normalize_lexical_path(r"C:\tmp\repo\a\..\b\.\").unwrap(),
        r"C:\tmp\repo\b"
    );
    assert_eq!(normalize_lexical_path("C:///a//b///").unwrap(), r"C:\a\b");
    assert_eq!(normalize_lexical_path(r"C:\..\a").unwrap(), r"C:\a");
    assert_eq!(
        normalize_lexical_path(r"\\server\share\").unwrap(),
        r"\\server\share\"
    );
    assert_eq!(
        normalize_lexical_path(r"\\server\share\repo\a\..\b\").unwrap(),
        r"\\server\share\repo\b"
    );

    // Non-absolute / drive-relative / root-relative / NUL paths must fail closed.
    for bad in [
        "",
        r"relative\path",
        r"\root-relative",
        "C:drive-relative",
        "C:\\tmp\\bad\0path",
    ] {
        assert_eq!(
            normalize_lexical_path(bad).unwrap_err().code,
            ErrorCode::InvalidArgument,
            "expected InvalidArgument for {bad:?}"
        );
    }

    // 2. Component-wise case-insensitive overlap on Windows drive & UNC roots.
    assert_eq!(
        detect_root_overlap(r"C:\Work\App", r"c:\work\app\"),
        Some(WorktreeOverlapKind::SameWorktree)
    );
    assert_eq!(
        detect_root_overlap(r"C:\Work\App", r"c:\work\app\sub\dir"),
        Some(WorktreeOverlapKind::NestedDirectory)
    );
    assert_eq!(detect_root_overlap(r"C:\Work\App", r"C:\Work\App2"), None);
    assert_eq!(detect_root_overlap(r"C:\Work\App", r"D:\Work\App"), None);
    assert_eq!(
        detect_root_overlap(r"\\server\share\repo", r"\\SERVER\SHARE\repo\crates"),
        Some(WorktreeOverlapKind::NestedDirectory)
    );
    assert_eq!(
        detect_root_overlap(r"\\server\shareA\repo", r"\\server\shareB\repo"),
        None
    );

    // 3. Linked worktree identity resolution on Windows drive paths and UNC paths.
    let mut id_canon = |p: &Path| p.to_path_buf();
    let mut win_probe = |p: &Path| {
        let s = p.to_string_lossy();
        if s.eq_ignore_ascii_case(r"C:\repos\main\.git") {
            GitPathProbe::Dir
        } else if s.eq_ignore_ascii_case(r"C:\repos\wt-2\.git") {
            GitPathProbe::File("gitdir: C:\\repos\\main\\.git\\worktrees\\wt-2\n".into())
        } else if s.eq_ignore_ascii_case(r"C:\repos\main\.git\worktrees\wt-2\commondir") {
            GitPathProbe::File("..\\..\n".into())
        } else if s.eq_ignore_ascii_case(r"\\filesrv\team\proj\.git") {
            GitPathProbe::Dir
        } else {
            GitPathProbe::NotFound
        }
    };

    let main_id =
        resolve_worktree_identity(r"C:\repos\main\crates\core", &mut id_canon, &mut win_probe)
            .unwrap();
    assert!(main_id.is_git_worktree);
    assert_eq!(main_id.project_root, r"C:\repos\main");
    assert_eq!(main_id.worktree_root, r"C:\repos\main");

    let linked_id =
        resolve_worktree_identity(r"C:\repos\wt-2\src", &mut id_canon, &mut win_probe).unwrap();
    assert!(linked_id.is_git_worktree);
    assert_eq!(linked_id.project_root, r"C:\repos\main");
    assert_eq!(linked_id.worktree_root, r"C:\repos\wt-2");

    let unc_id =
        resolve_worktree_identity(r"\\filesrv\team\proj\sub", &mut id_canon, &mut win_probe)
            .unwrap();
    assert!(unc_id.is_git_worktree);
    assert_eq!(unc_id.project_root, r"\\filesrv\team\proj");
    assert_eq!(unc_id.worktree_root, r"\\filesrv\team\proj");

    let peers = vec![ActiveWritePeer {
        reservation_id: "res-1".into(),
        state: "running".into(),
        kind: "codex".into(),
        pane_id: Some("w1:p2".into()),
        child_instance_id: Some("inst-2".into()),
        parent_instance_id: "inst-1".into(),
        worktree_root: r"c:\repos\main".into(),
    }];
    assert_eq!(
        detect_worktree_conflicts(&main_id.worktree_root, TaskWriteMode::Write, &peers).len(),
        1
    );
    assert!(
        detect_worktree_conflicts(&linked_id.worktree_root, TaskWriteMode::Write, &peers)
            .is_empty(),
        "distinct linked Windows worktree must not conflict with main worktree"
    );
    assert!(
        detect_worktree_conflicts(&main_id.worktree_root, TaskWriteMode::ReadOnly, &peers)
            .is_empty(),
        "read-only task must never conflict"
    );
}

// =============================================================================
// 6c. Native Windows Named Pipe Overlapped I/O & Loopback TCP Disconnect (FIX-16)
// =============================================================================

#[cfg(windows)]
#[test]
fn windows_native_named_pipe_overlapped_write_broken_pipe_vs_read_eof() {
    use std::io::{self, Read, Write};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use patmat::sys_windows::{apply_owner_only_dacl, create_private_dir_new_windows};
    use patmat::transport_windows::{
        WindowsIpcListener, WindowsIpcStream, is_raw_pipe_handle_disconnected,
    };

    let tmp = TempDir::new().unwrap();
    let rt_dir = tmp.path().join("run");
    create_private_dir_new_windows(&rt_dir).unwrap();
    apply_owner_only_dacl(&rt_dir).unwrap();
    let marker = rt_dir.join("pipe-fix16.sock");

    let listener = Arc::new(WindowsIpcListener::bind(&marker).expect("bind Windows Named Pipe"));

    // Helper: accept one server stream concurrently with client connect.
    let accept_pair = |l: &Arc<WindowsIpcListener>| -> (WindowsIpcStream, WindowsIpcStream) {
        let l_clone = Arc::clone(l);
        let t = thread::spawn(move || l_clone.accept().expect("accept client").0);
        let client = WindowsIpcStream::connect(&marker).expect("connect client");
        let server = t.join().expect("server accept thread");
        (server, client)
    };

    // 1. Round-trip I/O, kernel peer verification, empty write Ok(0), and CancelIoEx read timeout.
    let (mut server1, mut client1) = accept_pair(&listener);
    let peer_srv = server1.verify_peer().expect("server verify_peer");
    let peer_cli = client1.verify_peer().expect("client verify_peer");
    assert_eq!(peer_srv.pid, std::process::id());
    assert_eq!(peer_cli.pid, std::process::id());
    assert!(!server1.is_disconnected());
    assert!(!is_raw_pipe_handle_disconnected(server1.raw_handle_token()));

    assert_eq!(
        client1.write(&[]).expect("empty write must return Ok(0)"),
        0
    );
    client1.write_all(b"ping").unwrap();
    let mut got = [0u8; 4];
    server1.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping");

    // Overlapped read timeout exercises CancelIoEx + synchronous GetOverlappedResult completion.
    server1
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    let mut timeout_buf = [0u8; 16];
    let to_err = server1
        .read(&mut timeout_buf)
        .expect_err("idle pipe read must time out");
    assert_eq!(to_err.kind(), io::ErrorKind::TimedOut);

    server1
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client1.write_all(b"post-to").unwrap();
    let mut post_buf = [0u8; 7];
    server1.read_exact(&mut post_buf).unwrap();
    assert_eq!(&post_buf, b"post-to");

    // Closing client1 -> immediate non-empty write on server1 returns BrokenPipe (NEVER Ok(0)),
    // while empty write continues to return Ok(0).
    drop(client1);
    let disc_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < disc_deadline && !server1.is_disconnected() {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(server1.is_disconnected());
    assert!(is_raw_pipe_handle_disconnected(server1.raw_handle_token()));
    assert_eq!(server1.write(&[]).unwrap(), 0);
    let imm_write_err = server1
        .write(b"must-fail-broken-pipe")
        .expect_err("write to closed pipe must fail with BrokenPipe, never Ok(0)");
    assert_eq!(imm_write_err.kind(), io::ErrorKind::BrokenPipe);
    drop(server1);

    // 2. Pending overlapped Read when peer closes maps cleanly to EOF (`Ok(0)`).
    let (mut server2, client2) = accept_pair(&listener);
    server2
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let closer2 = thread::spawn(move || {
        thread::sleep(Duration::from_millis(70));
        drop(client2);
    });
    let mut eof_buf = [0u8; 32];
    let n_eof = server2
        .read(&mut eof_buf)
        .expect("pending overlapped read after peer close must return Ok(0) EOF");
    assert_eq!(n_eof, 0);
    closer2.join().unwrap();
    assert!(server2.is_disconnected());
    assert_eq!(server2.read(&mut eof_buf).unwrap(), 0);
    drop(server2);

    // 3. True overlapped Write (`ERROR_IO_PENDING` -> `wait_overlapped`) when peer closes without
    //    draining the 64 KiB pipe buffer MUST return `ErrorKind::BrokenPipe` (NEVER `Ok(0)`).
    let (mut server3, client3) = accept_pair(&listener);
    server3
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let closer3 = thread::spawn(move || {
        thread::sleep(Duration::from_millis(90));
        drop(client3);
    });
    let big_chunk = vec![b'W'; 256 * 1024];
    let mut overlapped_write_err: Option<io::Error> = None;
    for _ in 0..32 {
        match server3.write(&big_chunk) {
            Ok(n) => {
                assert!(
                    n > 0,
                    "non-empty Windows Named Pipe write must NEVER return Ok(0)"
                );
            }
            Err(e) => {
                overlapped_write_err = Some(e);
                break;
            }
        }
    }
    closer3.join().unwrap();
    let write_err = overlapped_write_err
        .expect("overlapped write against closing non-reading peer must return BrokenPipe");
    assert_eq!(
        write_err.kind(),
        io::ErrorKind::BrokenPipe,
        "expected BrokenPipe from overlapped write after peer close, got: {write_err}"
    );
}

#[cfg(windows)]
#[test]
fn windows_native_tcp_peer_disconnect_probe_idle_readable_fin_and_rst() {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::windows::io::AsRawSocket;
    use std::thread;
    use std::time::{Duration, Instant};

    use patmat::transport_windows::{
        TcpPeerState, is_windows_tcp_disconnected, probe_windows_tcp_peer_state,
    };

    #[repr(C)]
    struct WinLinger {
        l_onoff: u16,
        l_linger: u16,
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    }

    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_LINGER: i32 = 0x0080;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback TCP");
    let addr = listener.local_addr().unwrap();

    // 1. Idle open loopback TCP connection -> NoData (not disconnected).
    let mut client = TcpStream::connect(addr).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    assert_eq!(probe_windows_tcp_peer_state(&server), TcpPeerState::NoData);
    assert!(!is_windows_tcp_disconnected(&server));

    // 2. Readable bytes buffered -> ReadableBytes (not disconnected), peek is non-destructive.
    client.write_all(b"hello").unwrap();
    client.flush().unwrap();
    let read_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < read_deadline
        && probe_windows_tcp_peer_state(&server) != TcpPeerState::ReadableBytes
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        probe_windows_tcp_peer_state(&server),
        TcpPeerState::ReadableBytes
    );
    assert!(!is_windows_tcp_disconnected(&server));

    let mut got = [0u8; 5];
    server.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hello");
    assert_eq!(probe_windows_tcp_peer_state(&server), TcpPeerState::NoData);

    // 3. Clean TCP FIN -> CleanEof (disconnected).
    client.shutdown(Shutdown::Write).unwrap();
    let fin_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < fin_deadline
        && probe_windows_tcp_peer_state(&server) != TcpPeerState::CleanEof
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        probe_windows_tcp_peer_state(&server),
        TcpPeerState::CleanEof
    );
    assert!(is_windows_tcp_disconnected(&server));
    drop(client);
    drop(server);

    // 4. Abrupt TCP RST via Winsock SO_LINGER(1, 0) -> ConnectionReset (disconnected).
    let client_rst = TcpStream::connect(addr).unwrap();
    let (mut server_rst, _) = listener.accept().unwrap();
    assert_eq!(
        probe_windows_tcp_peer_state(&server_rst),
        TcpPeerState::NoData
    );
    // Queue 1 unread byte on client_rst AND set SO_LINGER { l_onoff: 1, l_linger: 0 } so dropping
    // client_rst deterministically transmits an immediate TCP RST on loopback.
    server_rst.write_all(b"x").unwrap();
    server_rst.flush().unwrap();
    let linger = WinLinger {
        l_onoff: 1,
        l_linger: 0,
    };
    let rc = unsafe {
        setsockopt(
            client_rst.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_LINGER,
            (&raw const linger).cast::<u8>(),
            std::mem::size_of::<WinLinger>() as i32,
        )
    };
    assert_eq!(rc, 0, "Winsock setsockopt(SO_LINGER) must succeed");
    drop(client_rst);

    let rst_deadline = Instant::now() + Duration::from_secs(2);
    let mut observed_rst = probe_windows_tcp_peer_state(&server_rst);
    while Instant::now() < rst_deadline && observed_rst != TcpPeerState::ConnectionReset {
        thread::sleep(Duration::from_millis(10));
        observed_rst = probe_windows_tcp_peer_state(&server_rst);
    }
    assert_eq!(
        observed_rst,
        TcpPeerState::ConnectionReset,
        "abrupt TCP RST must be classified as ConnectionReset"
    );
    assert!(is_windows_tcp_disconnected(&server_rst));
}

// =============================================================================
// 6d. Native Windows PATH, Process Liveness, Child Env & Launcher (FIX-04, FIX-17)
// =============================================================================

#[cfg(windows)]
#[test]
fn windows_native_path_discovery_multi_drive_spaces_non_ascii_and_case() {
    use patmat_host::process::{HostExecEnv, build_search_dirs};

    let tmp = TempDir::new().unwrap();
    let dir_spaced = tmp.path().join("Dir With Spaces");
    let dir_non_ascii = tmp.path().join("工具-αβγ");
    let dir_later = tmp.path().join("Later Bin");
    let home = tmp.path().join("User Home");
    let home_local_bin = home.join(".local").join("bin");
    fs::create_dir_all(&dir_spaced).unwrap();
    fs::create_dir_all(&dir_non_ascii).unwrap();
    fs::create_dir_all(&dir_later).unwrap();
    fs::create_dir_all(&home_local_bin).unwrap();

    let herdr_first = dir_spaced.join("herdr.cmd");
    let herdr_second = dir_later.join("herdr.exe");
    let hc_non_ascii = dir_non_ascii.join("hc.cmd");
    let kimi_non_ascii = dir_non_ascii.join("kimi.cmd");
    fs::write(&herdr_first, "@echo off\r\n").unwrap();
    fs::write(&herdr_second, "MZ").unwrap();
    fs::write(&hc_non_ascii, "@echo off\r\n").unwrap();
    fs::write(&kimi_non_ascii, "@echo off\r\n").unwrap();

    // Multi-drive PATH with spaces, non-ASCII characters, and mixed-case home\.local\bin.
    let synthetic_d_drive = PathBuf::from(r"D:\Tools With Spaces\Bin");
    let upper_local_bin = PathBuf::from(home_local_bin.to_string_lossy().to_ascii_uppercase());
    let joined_path = std::env::join_paths([
        &dir_spaced,
        &dir_non_ascii,
        &synthetic_d_drive,
        &dir_later,
        &upper_local_bin,
    ])
    .unwrap()
    .to_string_lossy()
    .into_owned();
    let home_str = home.to_string_lossy().into_owned();

    // Isolated mode (`augment_prod_dirs = false`): preserves multi-drive/spaced/non-ASCII dirs
    // without splitting on drive-letter `:` and without appending Unix system dirs.
    let isolated_dirs = build_search_dirs(&joined_path, Some(&home_str), false);
    assert!(
        isolated_dirs
            .iter()
            .any(|d| d.eq_ignore_ascii_case(r"D:\Tools With Spaces\Bin")),
        "multi-drive entry must not be split on ':': {isolated_dirs:?}"
    );
    assert!(
        isolated_dirs.iter().all(|d| !matches!(
            d.as_str(),
            "/opt/homebrew/bin" | "/usr/local/bin" | "/usr/bin" | "/bin"
        )),
        "Windows PATH must never append Unix system dirs: {isolated_dirs:?}"
    );

    let exec_env = HostExecEnv::resolve(&joined_path, Some(&home_str), None, false);
    assert_eq!(
        exec_env.herdr_bin.as_deref(),
        Some(herdr_first.as_path()),
        "directory-first precedence must select herdr.cmd in earlier spaced dir"
    );
    assert_eq!(
        exec_env.hc_bin.as_deref(),
        Some(hc_non_ascii.as_path()),
        "non-ASCII dir lookup must discover hc.cmd"
    );
    assert_eq!(
        exec_env.find_cli_binary("kimi").as_deref(),
        Some(kimi_non_ascii.as_path())
    );
    assert!(
        exec_env.find_binary("HERDR").is_some(),
        "Windows binary lookup must work case-insensitively"
    );

    // Production mode (`augment_prod_dirs = true`): deduplicates `.local\bin` case-insensitively,
    // adds `.kimi-code\bin`, and still never appends Unix system dirs.
    let prod_dirs = build_search_dirs(&joined_path, Some(&home_str), true);
    let local_bin_count = prod_dirs
        .iter()
        .filter(|d| d.eq_ignore_ascii_case(&home_local_bin.to_string_lossy()))
        .count();
    assert_eq!(
        local_bin_count, 1,
        "Windows .local\\bin must be deduplicated case-insensitively: {prod_dirs:?}"
    );
    assert!(
        prod_dirs
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&home.join(".kimi-code").join("bin").to_string_lossy())),
        "production Windows PATH should append .kimi-code\\bin: {prod_dirs:?}"
    );
    assert!(
        prod_dirs.iter().all(|d| !matches!(
            d.as_str(),
            "/opt/homebrew/bin" | "/usr/local/bin" | "/usr/bin" | "/bin"
        )),
        "production Windows PATH must never append Unix system dirs: {prod_dirs:?}"
    );
}

#[cfg(windows)]
#[test]
fn windows_native_process_liveness_wait_pre_post_and_exited_handle() {
    use std::process::Stdio;
    use std::thread;
    use std::time::{Duration, Instant};

    use patmat_host::process::{is_process_descendant, process_start_time_and_ppid};

    // 1. Invalid PIDs fail closed.
    assert_eq!(process_start_time_and_ppid(0), None);
    assert_eq!(process_start_time_and_ppid(-1), None);

    // 2. Current live process reports stable non-zero creation time & parent PID.
    let me = std::process::id() as i32;
    let (my_start_1, my_ppid_1) =
        process_start_time_and_ppid(me).expect("current live process must be observable");
    let (my_start_2, my_ppid_2) =
        process_start_time_and_ppid(me).expect("second probe of current live process");
    assert!(my_start_1 > 0);
    assert!(my_ppid_1 > 0);
    assert_eq!(my_start_1, my_start_2);
    assert_eq!(my_ppid_1, my_ppid_2);

    // 3. Live spawned child process reports non-zero creation time and parent PID == current PID.
    let mut live_child = Command::new("cmd.exe")
        .args(["/C", "ping", "-n", "30", "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live child");
    let live_pid = live_child.id() as i32;
    let live_info = process_start_time_and_ppid(live_pid);
    let live_descendant = is_process_descendant(live_pid, me);
    let _ = live_child.kill();
    let _ = live_child.wait();

    let (child_start, child_ppid) =
        live_info.expect("live child process must report start time and ppid");
    assert!(child_start > 0);
    assert_eq!(child_ppid, me);
    assert!(live_descendant);

    // 4. Exited child process MUST return None via `WaitForSingleObject(handle, 0) == WAIT_OBJECT_0`
    //    EVEN WHILE `Child` still holds the OS process handle open (keeping PID alive in kernel!).
    let mut exited_child = Command::new("cmd.exe")
        .args(["/C", "exit", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn short-lived child");
    let exited_pid = exited_child.id() as i32;
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    let mut has_exited = false;
    while Instant::now() < wait_deadline {
        if exited_child.try_wait().unwrap().is_some() {
            has_exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(has_exited, "short-lived child must exit promptly");
    assert_eq!(
        process_start_time_and_ppid(exited_pid),
        None,
        "exited process must return None even while parent still holds Child handle"
    );
    drop(exited_child);
    assert_eq!(process_start_time_and_ppid(exited_pid), None);
}

#[cfg(windows)]
#[test]
fn windows_native_isolated_host_and_dsh_child_environments() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::Stdio;
    use std::thread;
    use std::time::Duration;

    use patmat::sys_windows::{
        apply_owner_only_dacl, create_private_dir_new_windows, ensure_private_dir_tree_windows,
        normalize_windows_key_path,
    };
    use patmat::transport_windows::WindowsIpcListener;
    use patmat_host::process::{HostExecEnv, SubprocessLimiter, run_host_command};

    let tmp = TempDir::new().unwrap();
    let parse_kv = |raw: &str| -> HashMap<String, String> {
        let mut map = HashMap::new();
        for line in raw.lines() {
            if let Some((k, v)) = line.trim_end_matches('\r').split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
        map
    };

    // 1. Host child (`run_host_command`) preserves minimal Windows runtime vars while scrubbing
    //    parent Cargo/non-allowlisted variables via `env_clear()`.
    let host_bin_dir = tmp.path().join("host-bin");
    let host_home = tmp.path().join("host-home");
    fs::create_dir_all(&host_bin_dir).unwrap();
    fs::create_dir_all(&host_home).unwrap();
    let host_probe = host_bin_dir.join("host_env_probe.cmd");
    fs::write(
        &host_probe,
        "@echo off\r\n\
         echo SYSTEMROOT=%SYSTEMROOT%\r\n\
         echo WINDIR=%WINDIR%\r\n\
         echo COMSPEC=%COMSPEC%\r\n\
         echo PATHEXT=%PATHEXT%\r\n\
         echo HOME=%HOME%\r\n\
         echo USERPROFILE=%USERPROFILE%\r\n\
         echo EXTRA_PROBE_KEY=%EXTRA_PROBE_KEY%\r\n\
         echo CARGO_MANIFEST_DIR=%CARGO_MANIFEST_DIR%\r\n\
         exit /b 0\r\n",
    )
    .unwrap();
    let exec_env = HostExecEnv::resolve(
        &host_bin_dir.to_string_lossy(),
        Some(&host_home.to_string_lossy()),
        None,
        false,
    );
    let limiter = SubprocessLimiter::new(4);
    let host_out = run_host_command(
        &host_probe,
        &[],
        &exec_env,
        &[("EXTRA_PROBE_KEY", "ok")],
        None,
        Duration::from_secs(5),
        &limiter,
    )
    .expect("run_host_command env probe");
    assert_eq!(host_out.status, Some(0));
    let host_kv = parse_kv(&host_out.stdout);
    for key in ["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE"] {
        assert!(
            host_kv.get(key).is_some_and(|v| !v.is_empty()),
            "host child missing allowlisted Windows var {key}: {host_kv:?}"
        );
    }
    assert_eq!(
        normalize_windows_key_path(Path::new(host_kv.get("HOME").unwrap())),
        normalize_windows_key_path(&host_home)
    );
    assert_eq!(
        host_kv.get("EXTRA_PROBE_KEY").map(String::as_str),
        Some("ok")
    );
    assert_eq!(
        host_kv.get("CARGO_MANIFEST_DIR").map(String::as_str),
        Some(""),
        "env_clear() must scrub non-allowlisted parent env vars from host child: {host_kv:?}"
    );

    // 2. Real `patmat-rs dsh-bridge` child environment isolation on Windows:
    //    preserves SYSTEMROOT/WINDIR/COMSPEC/PATHEXT while isolating HOME/USERPROFILE/
    //    APPDATA/LOCALAPPDATA/TEMP/TMP/TMPDIR/DSH_HOME and never leaking parent user dirs/secrets.
    let rt_dir = tmp.path().join("bridge-run");
    create_private_dir_new_windows(&rt_dir).unwrap();
    apply_owner_only_dacl(&rt_dir).unwrap();
    let attach_marker = rt_dir.join("dsh-attach.sock");
    let token_file = rt_dir.join("dsh.token");
    let attach_token = "win-dsh-env-test-token-0123456789abcdef";
    fs::write(&token_file, format!("{attach_token}\n")).unwrap();
    apply_owner_only_dacl(&token_file).unwrap();

    let dsh_cwd = tmp.path().join("dsh-cwd");
    let dsh_home = tmp.path().join("dsh-home");
    let dsh_iso_home = tmp.path().join("dsh-iso-home");
    let fake_real_profile = tmp.path().join("real-user-profile");
    fs::create_dir_all(&dsh_cwd).unwrap();
    ensure_private_dir_tree_windows(&dsh_home, "dsh").unwrap();
    ensure_private_dir_tree_windows(&dsh_iso_home, "dsh").unwrap();
    fs::create_dir_all(fake_real_profile.join("AppData").join("Roaming")).unwrap();
    fs::create_dir_all(fake_real_profile.join("AppData").join("Local")).unwrap();

    let fake_dsh = tmp.path().join("fake_dsh.cmd");
    fs::write(
        &fake_dsh,
        "@echo off\r\n\
         echo SYSTEMROOT=%SYSTEMROOT%\r\n\
         echo WINDIR=%WINDIR%\r\n\
         echo COMSPEC=%COMSPEC%\r\n\
         echo PATHEXT=%PATHEXT%\r\n\
         echo HOME=%HOME%\r\n\
         echo USERPROFILE=%USERPROFILE%\r\n\
         echo APPDATA=%APPDATA%\r\n\
         echo LOCALAPPDATA=%LOCALAPPDATA%\r\n\
         echo TEMP=%TEMP%\r\n\
         echo TMP=%TMP%\r\n\
         echo TMPDIR=%TMPDIR%\r\n\
         echo DSH_HOME=%DSH_HOME%\r\n\
         echo DSH_TELEMETRY_DISABLED=%DSH_TELEMETRY_DISABLED%\r\n\
         echo CANARY_SECRET=%CANARY_SECRET%\r\n\
         echo CARGO_MANIFEST_DIR=%CARGO_MANIFEST_DIR%\r\n\
         exit /b 0\r\n",
    )
    .unwrap();

    let listener = WindowsIpcListener::bind(&attach_marker).expect("bind dsh-bridge listener");
    let ack_json = serde_json::json!({
        "ok": true,
        "dsh_bin": fake_dsh.to_string_lossy(),
        "dsh_home": dsh_home.to_string_lossy(),
        "isolated_home": dsh_iso_home.to_string_lossy(),
        "path": std::env::var("PATH").unwrap_or_default(),
    })
    .to_string();

    let server_thread = thread::spawn(move || -> String {
        let (mut writer, ()) = listener.accept().expect("accept dsh-bridge");
        let read_s = writer.try_clone().expect("clone server pipe");
        read_s
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut reader = BufReader::new(read_s);

        let mut hello_line = String::new();
        reader.read_line(&mut hello_line).unwrap();
        let hello: Value = serde_json::from_str(hello_line.trim()).unwrap();
        assert_eq!(hello["token"], attach_token);

        writeln!(writer, "{ack_json}").unwrap();
        writer.flush().unwrap();

        let mut info_line = String::new();
        reader.read_line(&mut info_line).unwrap();
        let info: Value = serde_json::from_str(info_line.trim()).unwrap();
        assert_eq!(info["profile"], "acp");

        writeln!(writer, "{{\"bound\":true}}").unwrap();
        writer.flush().unwrap();

        let mut relayed = String::new();
        reader.read_to_string(&mut relayed).unwrap();
        relayed
    });

    let bridge_status = Command::new(patmat_bin())
        .args([
            "dsh-bridge",
            "--attach-socket",
            attach_marker.to_str().unwrap(),
            "--token-file",
            token_file.to_str().unwrap(),
            "--cwd",
            dsh_cwd.to_str().unwrap(),
        ])
        .env("USERPROFILE", &fake_real_profile)
        .env("APPDATA", fake_real_profile.join("AppData").join("Roaming"))
        .env(
            "LOCALAPPDATA",
            fake_real_profile.join("AppData").join("Local"),
        )
        .env("CANARY_SECRET", "top-secret-must-not-leak")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run patmat-rs dsh-bridge");

    let relayed = server_thread.join().expect("dsh-bridge server thread");
    assert!(
        bridge_status.status.success(),
        "dsh-bridge exited {:?}: stderr={}",
        bridge_status.status.code(),
        String::from_utf8_lossy(&bridge_status.stderr)
    );

    let dsh_kv = parse_kv(&relayed);
    for key in ["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"] {
        assert!(
            dsh_kv.get(key).is_some_and(|v| !v.is_empty()),
            "dsh child missing minimal Windows system var {key}: {dsh_kv:?}"
        );
    }
    assert_eq!(
        normalize_windows_key_path(Path::new(dsh_kv.get("HOME").unwrap())),
        normalize_windows_key_path(&dsh_iso_home)
    );
    assert_eq!(
        normalize_windows_key_path(Path::new(dsh_kv.get("USERPROFILE").unwrap())),
        normalize_windows_key_path(&dsh_iso_home)
    );
    assert_eq!(
        normalize_windows_key_path(Path::new(dsh_kv.get("APPDATA").unwrap())),
        normalize_windows_key_path(&dsh_iso_home.join("AppData").join("Roaming"))
    );
    assert_eq!(
        normalize_windows_key_path(Path::new(dsh_kv.get("LOCALAPPDATA").unwrap())),
        normalize_windows_key_path(&dsh_iso_home.join("AppData").join("Local"))
    );
    let expected_tmp = dsh_home.join("tmp");
    for tmp_key in ["TEMP", "TMP", "TMPDIR"] {
        assert_eq!(
            normalize_windows_key_path(Path::new(dsh_kv.get(tmp_key).unwrap())),
            normalize_windows_key_path(&expected_tmp),
            "dsh {tmp_key} must point to isolated tmp dir"
        );
    }
    assert_eq!(
        normalize_windows_key_path(Path::new(dsh_kv.get("DSH_HOME").unwrap())),
        normalize_windows_key_path(&dsh_home)
    );
    assert_eq!(
        dsh_kv.get("DSH_TELEMETRY_DISABLED").map(String::as_str),
        Some("1")
    );
    assert_eq!(dsh_kv.get("CANARY_SECRET").map(String::as_str), Some(""));
    assert_eq!(
        dsh_kv.get("CARGO_MANIFEST_DIR").map(String::as_str),
        Some("")
    );
    assert!(
        !relayed.to_ascii_lowercase().contains("real-user-profile"),
        "real user profile/APPDATA must NEVER leak into dsh child: {relayed}"
    );
}

#[cfg(windows)]
#[test]
fn windows_native_patmat_cmd_launcher_missing_patmat_bin_exits_4() {
    let tmp = TempDir::new().unwrap();
    let bin_dir = tmp.path().join("bundle").join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let launcher = bin_dir.join("patmat.cmd");
    let exe_copy = bin_dir.join("patmat-rs.exe");
    fs::copy(repo_root().join("scripts/patmat.cmd"), &launcher).unwrap();
    fs::copy(patmat_bin(), &exe_copy).unwrap();

    // 1. Unset PATMAT_BIN resolves sibling bin\patmat-rs.exe and exits 0.
    let ok_out = Command::new(&launcher)
        .arg("version")
        .env_remove("PATMAT_BIN")
        .output()
        .expect("run patmat.cmd version");
    assert!(
        ok_out.status.success(),
        "patmat.cmd version failed (exit={:?}): stderr={}",
        ok_out.status.code(),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ok_out.stdout).trim(),
        format!("patmat {VERSION}")
    );

    // 2. Explicit missing PATMAT_BIN MUST exit 4 immediately (never fall back to sibling exe).
    let missing_bin = tmp.path().join("nonexistent").join("patmat-rs.exe");
    let miss_out = Command::new(&launcher)
        .arg("version")
        .env("PATMAT_BIN", &missing_bin)
        .output()
        .expect("run patmat.cmd with missing PATMAT_BIN");
    assert_eq!(
        miss_out.status.code(),
        Some(4),
        "patmat.cmd with missing PATMAT_BIN must exit 4: stdout={} stderr={}",
        String::from_utf8_lossy(&miss_out.stdout),
        String::from_utf8_lossy(&miss_out.stderr)
    );
    let miss_err = String::from_utf8_lossy(&miss_out.stderr);
    assert!(
        miss_err.contains("binary_missing") && miss_err.contains("PATMAT_BIN"),
        "expected binary_missing + PATMAT_BIN on stderr, got: {miss_err}"
    );

    // 3. Explicit directory PATMAT_BIN MUST also exit 4 immediately.
    let dir_out = Command::new(&launcher)
        .arg("version")
        .env("PATMAT_BIN", &bin_dir)
        .output()
        .expect("run patmat.cmd with directory PATMAT_BIN");
    assert_eq!(
        dir_out.status.code(),
        Some(4),
        "patmat.cmd with directory PATMAT_BIN must exit 4"
    );
}

#[cfg(windows)]
#[test]
fn windows_native_fix21_private_object_helpers_handle_bound_read_and_gate_cutoffs() {
    use std::io::Write;

    use patmat::sys_windows::{
        WindowsPrivateDirError, create_private_file_exclusive_windows,
        ensure_private_dir_classified_windows, ensure_private_dir_tree_windows,
        open_existing_private_file_windows, read_existing_private_file_bounded_windows,
        verify_owner_only_file_handle_windows, verify_owner_only_path,
        write_private_file_exclusive_windows,
    };
    use patmat_core::service::{QueuePauseReason, QueueResumeGateRecord, UninstallWorkSummary};

    let tmp = TempDir::new().unwrap();

    // 1. Multi-level private dir creation builds every missing parent and leaf top-down with
    //    protected owner-only DACLs (never plain create_dir_all).
    let deep_parent = tmp.path().join("fix21-root").join("nested-parent");
    let deep_leaf = deep_parent.join("state");
    let leaf_info = ensure_private_dir_tree_windows(&deep_leaf, "daemon")
        .expect("ensure_private_dir_tree_windows must create nested private dirs");
    assert_eq!(
        leaf_info.kind,
        patmat_core::windows_file_identity::WindowsObjectKind::Directory
    );
    verify_owner_only_path(&tmp.path().join("fix21-root"), "daemon").unwrap();
    verify_owner_only_path(&deep_parent, "daemon").unwrap();
    verify_owner_only_path(&deep_leaf, "daemon").unwrap();

    // 2. Classified dir errors separate Integrity rejections (traversal, NTFS junction, broad DACL)
    //    from OsIo rejections (non-directory parent).
    let traversal = deep_leaf.join("..").join("escape");
    let trav_err = ensure_private_dir_classified_windows(&traversal, "daemon")
        .expect_err(".. traversal must fail closed");
    assert!(matches!(trav_err, WindowsPrivateDirError::Integrity(_)));

    let file_as_parent = tmp.path().join("not-a-dir");
    fs::write(&file_as_parent, b"regular-file").unwrap();
    let os_io_err = ensure_private_dir_classified_windows(&file_as_parent.join("child"), "daemon")
        .expect_err("regular file parent must classify as OsIo");
    assert!(matches!(os_io_err, WindowsPrivateDirError::OsIo { .. }));

    let victim_dir = tmp.path().join("fix21-victim");
    fs::create_dir(&victim_dir).unwrap();
    let victim_sentinel = victim_dir.join("KEEP.txt");
    fs::write(&victim_sentinel, b"DO_NOT_TOUCH").unwrap();
    let dir_junction = tmp.path().join("fix21-junction");
    let mklink = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            dir_junction.to_str().unwrap(),
            victim_dir.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cmd mklink /J");
    assert!(mklink.status.success(), "mklink /J failed");

    let junc_err = ensure_private_dir_classified_windows(&dir_junction.join("sub"), "daemon")
        .expect_err("NTFS junction ancestor must fail closed");
    assert!(matches!(
        junc_err,
        WindowsPrivateDirError::Integrity(ref err) if err.code == ErrorCode::AuthDenied
    ));
    assert_eq!(fs::read(&victim_sentinel).unwrap(), b"DO_NOT_TOUCH");

    // 3. Exclusive private file creation guarantees 0 bytes on disk before verified protection,
    //    refuses overwriting existing files, and supports handle-bound bounded reads.
    let missing_file = deep_leaf
        .join("absent-subdir")
        .join("queue-resume-gate.json");
    assert!(
        open_existing_private_file_windows(&missing_file, "service")
            .expect("missing file under clean ancestors must return Ok(None)")
            .is_none()
    );
    assert!(
        read_existing_private_file_bounded_windows(&missing_file, 64 * 1024, "service")
            .expect("missing bounded read must return Ok(None)")
            .is_none()
    );

    let excl_file = deep_leaf.join("exclusive.tmp");
    let mut verified = create_private_file_exclusive_windows(&excl_file, "service")
        .expect("create_private_file_exclusive_windows");
    assert_eq!(
        verified.file.metadata().unwrap().len(),
        0,
        "newly created private file must be empty before caller writes sensitive bytes"
    );
    verify_owner_only_file_handle_windows(&verified.file, &excl_file, "service").unwrap();
    verified.file.write_all(b"verified-payload").unwrap();
    verified.file.flush().unwrap();
    drop(verified);

    let gate_file = deep_leaf.join("queue-resume-gate.json");
    let gate_bytes = br#"{"schema_version":1,"paused":true}"#;
    let written_info =
        write_private_file_exclusive_windows(&gate_file, gate_bytes, true, "service")
            .expect("write_private_file_exclusive_windows");
    let overwrite_err =
        write_private_file_exclusive_windows(&gate_file, b"OVERWRITE", true, "service")
            .expect_err("exclusive write must refuse existing file");
    assert_eq!(overwrite_err.code, ErrorCode::DaemonUnavailable);
    assert_eq!(fs::read(&gate_file).unwrap(), gate_bytes);

    let (read_back, read_info) =
        read_existing_private_file_bounded_windows(&gate_file, 1024, "service")
            .expect("bounded read of owner-only file")
            .expect("file must exist");
    assert_eq!(read_back, gate_bytes);
    assert_eq!(read_info.identity, written_info.identity);

    let too_large = read_existing_private_file_bounded_windows(&gate_file, 8, "service")
        .expect_err("exceeding max_bytes must fail with MessageTooLarge");
    assert_eq!(too_large.code, ErrorCode::MessageTooLarge);

    // Junction ancestor must fail closed on read (never Ok(None) or following the junction).
    let junc_read =
        read_existing_private_file_bounded_windows(&dir_junction.join("KEEP.txt"), 1024, "service")
            .expect_err("junction ancestor must fail bounded private read");
    assert_eq!(junc_read.code, ErrorCode::AuthDenied);

    // Broadening DACL on the private file must be rejected directly on the handle.
    let icacls = Command::new("icacls")
        .args([gate_file.to_str().unwrap(), "/grant", "*S-1-1-0:R"])
        .output();
    if icacls.is_ok_and(|out| out.status.success()) {
        let broad_err = read_existing_private_file_bounded_windows(&gate_file, 1024, "service")
            .expect_err("Everyone-readable file must fail handle-bound DACL audit");
        assert_eq!(broad_err.code, ErrorCode::AuthDenied);

        let raw_handle = fs::File::open(&gate_file).unwrap();
        let handle_err = verify_owner_only_file_handle_windows(&raw_handle, &gate_file, "service")
            .expect_err("verify_owner_only_file_handle_windows must reject broadened DACL");
        assert_eq!(handle_err.code, ErrorCode::AuthDenied);
    }

    // 4. QueueResumeGateRecord negative cutoff guard (deserialization, validate(), defense-in-depth).
    let neg_queue_json = r#"{
        "schema_version": 1,
        "paused": true,
        "reason": "uninstall_preserved_data",
        "paused_at_ms": 1700000000000,
        "requires_user_confirmation": true,
        "unknown_deliveries_remain_isolated": true,
        "pending_snapshot": {
            "running_count": 0,
            "queued_count": 1,
            "delivery_unknown_count": 0,
            "source": "fix21-test"
        },
        "max_paused_queue_seq": -1
    }"#;
    assert!(
        serde_json::from_str::<QueueResumeGateRecord>(neg_queue_json).is_err(),
        "negative max_paused_queue_seq must fail closed during deserialization"
    );
    let neg_notif_json = neg_queue_json.replace(
        "\"max_paused_queue_seq\": -1",
        "\"max_paused_notification_seq\": -5",
    );
    assert!(
        serde_json::from_str::<QueueResumeGateRecord>(&neg_notif_json).is_err(),
        "negative max_paused_notification_seq must fail closed during deserialization"
    );

    let bad_gate = QueueResumeGateRecord::armed_with_cutoffs(
        QueuePauseReason::UninstallPreservedData,
        1_700_000_000_000,
        Some(VERSION.to_string()),
        UninstallWorkSummary::default(),
        Some(-3),
        Some(-2),
        None,
    );
    assert!(bad_gate.validate().is_err());
    assert_eq!(bad_gate.paused_queue_cutoff(), Some(None));
    assert_eq!(bad_gate.paused_notification_cutoff(), Some(None));
    assert!(bad_gate.is_queue_seq_gated(1));
    assert!(bad_gate.is_notification_seq_gated(1));

    let good_gate = QueueResumeGateRecord::armed_with_cutoffs(
        QueuePauseReason::UninstallPreservedData,
        1_700_000_000_000,
        Some(VERSION.to_string()),
        UninstallWorkSummary::default(),
        Some(5),
        Some(0),
        Some(0),
    );
    good_gate.validate().unwrap();
    assert!(good_gate.is_queue_seq_gated(5));
    assert!(!good_gate.is_queue_seq_gated(6));
    assert!(!good_gate.is_notification_seq_gated(1));

    let _ = fs::remove_dir(&dir_junction);
}

#[cfg(windows)]
#[test]
fn windows_native_fix24_process_liveness_and_full_executable_identity() {
    use std::process::Stdio;
    use std::thread;
    use std::time::{Duration, Instant};

    use patmat::sys_windows::query_process_executable_path;
    use patmat_core::windows_file_identity::{
        WindowsIdentityError, inspect_regular_file_identity, verify_identity_matches,
    };
    use patmat_host::process::process_start_time_and_ppid;

    let tmp = TempDir::new().unwrap();

    // 1. Live child reports consistent start time + PPID via shared WaitForSingleObject-guarded
    //    probe, and its executable path resolves to a stable kernel WindowsFileIdentity.
    let me = std::process::id() as i32;
    let mut live_child = Command::new("cmd.exe")
        .args(["/C", "ping", "-n", "30", "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live child");
    let live_pid = live_child.id();
    let live_probe = process_start_time_and_ppid(live_pid as i32);
    let live_exe = query_process_executable_path(live_pid);
    let _ = live_child.kill();
    let _ = live_child.wait();

    let (live_start, live_ppid) =
        live_probe.expect("live child process must pass shared liveness probe");
    assert!(live_start > 0);
    assert_eq!(live_ppid, me);

    let exe_path = live_exe.expect("query_process_executable_path must resolve live child exe");
    let exe_id_1 = inspect_regular_file_identity(&exe_path)
        .expect("inspect live child executable full WindowsFileIdentity");
    let exe_id_2 = inspect_regular_file_identity(&exe_path).unwrap();
    verify_identity_matches(exe_id_1.identity, exe_id_2.identity)
        .expect("repeated executable identity inspection must match");

    // 2. Exited child still pinned by open Child handle MUST fail closed (WaitForSingleObject).
    let mut exited_child = Command::new("cmd.exe")
        .args(["/C", "exit", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn short-lived child");
    let exited_pid = exited_child.id() as i32;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if exited_child.try_wait().unwrap().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        process_start_time_and_ppid(exited_pid),
        None,
        "exited child handle must fail closed instead of reading undefined exit time"
    );
    drop(exited_child);

    // 3. Same-size, same-mtime executable replacement MUST be detected by kernel WindowsFileIdentity
    //    (eliminating the old (len, mtime) spoofability fixed by FIX-24).
    let fake_exe = tmp.path().join("agent-peer.exe");
    let moved_aside = tmp.path().join("agent-peer.old.exe");
    let payload_v1 = b"MZ_FIX24_SAME_LEN_BINARY_V1_0001";
    let payload_v2 = b"MZ_FIX24_SAME_LEN_BINARY_V2_0002";
    assert_eq!(payload_v1.len(), payload_v2.len());

    fs::write(&fake_exe, payload_v1).unwrap();
    let orig_mtime = fs::metadata(&fake_exe).unwrap().modified().unwrap();
    let orig_len = fs::metadata(&fake_exe).unwrap().len();
    let id_v1 = inspect_regular_file_identity(&fake_exe).unwrap().identity;

    fs::rename(&fake_exe, &moved_aside).unwrap();
    {
        let mut replacement = fs::File::create(&fake_exe).unwrap();
        std::io::Write::write_all(&mut replacement, payload_v2).unwrap();
        replacement.sync_all().unwrap();
        replacement.set_modified(orig_mtime).unwrap();
    }
    let meta_v2 = fs::metadata(&fake_exe).unwrap();
    assert_eq!(meta_v2.len(), orig_len);
    assert_eq!(meta_v2.modified().unwrap(), orig_mtime);

    let id_v2 = inspect_regular_file_identity(&fake_exe).unwrap().identity;
    assert_ne!(
        id_v1, id_v2,
        "replaced executable with identical size+mtime must yield a distinct kernel file identity"
    );
    assert!(matches!(
        verify_identity_matches(id_v1, id_v2),
        Err(WindowsIdentityError::IdentityMismatch { .. })
    ));

    // 4. Reparse point (junction or file symlink) at executable path fails closed.
    let junc_exe = tmp.path().join("junction-peer.exe");
    let junc_target = tmp.path().join("junc-target-dir");
    fs::create_dir(&junc_target).unwrap();
    let mklink = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junc_exe.to_str().unwrap(),
            junc_target.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cmd mklink /J");
    assert!(mklink.status.success(), "mklink /J failed");
    assert!(matches!(
        inspect_regular_file_identity(&junc_exe),
        Err(WindowsIdentityError::ReparsePoint)
    ));
    let _ = fs::remove_dir(&junc_exe);

    let sym_exe = tmp.path().join("symlink-peer.exe");
    if std::os::windows::fs::symlink_file(&fake_exe, &sym_exe).is_ok() {
        assert!(matches!(
            inspect_regular_file_identity(&sym_exe),
            Err(WindowsIdentityError::ReparsePoint)
        ));
        let _ = fs::remove_file(&sym_exe);
    }
}

#[cfg(windows)]
#[test]
fn windows_native_fix25_bundle_and_uninstall_no_reparse_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let pe_x64 = make_pe_header(0x8664);

    // 1. Valid Windows x64 staged bundle passes 6-point verification via compiled CLI.
    let real_bundle = tmp.path().join("real-bundle");
    build_windows_staged_bundle(&real_bundle, VERSION, &pe_x64, None);
    let (ok, doc) = run_verify_bundle_cli(&real_bundle, VERSION, None);
    assert!(ok, "valid windows-x64 bundle must pass: {doc}");

    // 2. NTFS junction as bundle root fails Permissions fail-closed.
    let junction_root = tmp.path().join("junction-bundle-root");
    let mk_root = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junction_root.to_str().unwrap(),
            real_bundle.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cmd mklink /J");
    assert!(mk_root.status.success(), "mklink /J for bundle root failed");
    let (ok_jroot, doc_jroot) = run_verify_bundle_cli(&junction_root, VERSION, None);
    assert!(!ok_jroot, "junction bundle root must fail: {doc_jroot}");
    assert!(
        doc_jroot["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == BundleCheckKind::Permissions.as_str()),
        "expected Permissions error for junction bundle root: {doc_jroot}"
    );
    let _ = fs::remove_dir(&junction_root);

    // 3. NTFS junction inside staged bundle fails Permissions without touching external victim.
    let external_victim = tmp.path().join("bundle-victim");
    fs::create_dir(&external_victim).unwrap();
    let victim_file = external_victim.join("KEEP.txt");
    fs::write(&victim_file, b"BUNDLE_VICTIM_INTACT").unwrap();

    let staged_nested_junc = tmp.path().join("staged-nested-junc");
    build_windows_staged_bundle(&staged_nested_junc, VERSION, &pe_x64, None);
    let inner_junc = staged_nested_junc.join("mods").join("escaped-junction");
    let mk_inner = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            inner_junc.to_str().unwrap(),
            external_victim.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cmd mklink /J");
    assert!(mk_inner.status.success(), "mklink /J inside bundle failed");
    let (ok_inner, doc_inner) = run_verify_bundle_cli(&staged_nested_junc, VERSION, None);
    assert!(
        !ok_inner,
        "nested junction inside bundle must fail: {doc_inner}"
    );
    assert!(
        doc_inner["data"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["check"] == BundleCheckKind::Permissions.as_str()),
        "expected Permissions error for nested junction: {doc_inner}"
    );
    assert_eq!(fs::read(&victim_file).unwrap(), b"BUNDLE_VICTIM_INTACT");
    let _ = fs::remove_dir(&inner_junc);

    // 4. `patmat-rs uninstall` fail-closed Windows state_dir matrix across `--purge-data`,
    //    `--purge-data --dry-run`, `--purge-data --wait`, and non-purge guidance.
    let run_isolated_uninstall = |home: &Path,
                                  appdata: &Path,
                                  localappdata: &Path,
                                  patmat_home: &Path,
                                  extra_args: &[&str]| {
        let mut args = vec!["uninstall"];
        args.extend_from_slice(extra_args);
        args.push("--json");
        let out = Command::new(patmat_bin())
            .args(&args)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("APPDATA", appdata)
            .env("LOCALAPPDATA", localappdata)
            .env("PATMAT_HOME", patmat_home)
            .env_remove("PATMAT_TEST_MODE")
            .env_remove("PATMAT_STATE_DIR")
            .env_remove("PATMAT_CONFIG_DIR")
            .env_remove("PATMAT_INSTALL_STATE_DIR")
            .output()
            .expect("spawn patmat-rs uninstall");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!(
                "expected JSON from uninstall {:?} (exit={:?}): {e}\nstdout={stdout}\nstderr={}",
                args,
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (out.status.success(), parsed)
    };

    let assert_unsafe_state_dir_blocked = |ok: bool, doc: &Value, label: &str| {
        assert!(
            !ok && doc["ok"] == false,
            "{label}: expected fail-closed refusal: {doc}"
        );
        assert_eq!(
            doc["error"]["code"], "install_failed",
            "{label}: expected install_failed error code: {doc}"
        );
        assert_eq!(doc["data"]["mode"], "uninstall", "{label}: {doc}");
        assert_eq!(doc["data"]["purge_data"], true, "{label}: {doc}");
        assert_eq!(
            doc["data"]["items"],
            serde_json::json!([]),
            "{label}: blocked purge plan must have empty items: {doc}"
        );
        assert_eq!(
            doc["data"]["parse_errors"],
            serde_json::json!([]),
            "{label}: external corrupted manifest must NEVER be read: {doc}"
        );
        assert!(
            doc["data"].get("uninstall_impact").is_none(),
            "{label}: blocked purge plan must NOT fabricate uninstall_impact: {doc}"
        );
        assert!(
            doc["data"].get("queue_resume_gate").is_none(),
            "{label}: blocked purge plan must NOT load queue_resume_gate: {doc}"
        );
        assert!(
            doc["data"].get("left_in_place").is_none(),
            "{label}: blocked purge plan must NOT enter build_purged_left_in_place: {doc}"
        );
        let conflicts = doc["data"]["conflicts"]
            .as_array()
            .expect("expected conflicts array in blocked purge plan");
        assert!(
            conflicts.iter().any(|c| {
                c["severity"] == "error"
                    && c["component"] == "personal:daemon_lock"
                    && c["kind"] == "unsafe_state_directory"
            }),
            "{label}: expected personal:daemon_lock/unsafe_state_directory conflict: {doc}"
        );
    };

    let make_iso_dirs = |name: &str| {
        let base = tmp.path().join(name);
        let home = base.join("user");
        let appdata = home.join("AppData").join("Roaming");
        let local = home.join("AppData").join("Local");
        let patmat_home = home.join("pat-mat");
        fs::create_dir_all(&appdata).unwrap();
        fs::create_dir_all(&local).unwrap();
        fs::create_dir_all(&patmat_home).unwrap();
        (home, appdata, local, patmat_home)
    };

    // 4a. State dir itself is an NTFS junction (`mklink /J`) pointing to an external target
    //     containing a corrupted `install-manifest.json`, credential candidate, and sentinel.
    let (iso1_home, iso1_appdata, iso1_local, iso1_patmat_home) =
        make_iso_dirs("iso-purge-state-junc");
    fs::create_dir_all(iso1_local.join("patmat")).unwrap();
    let purge_victim_1 = tmp.path().join("purge-victim-1");
    fs::create_dir_all(purge_victim_1.join("credentials")).unwrap();
    let purge_sentinel_1 = purge_victim_1.join("SENTINEL.txt");
    fs::write(&purge_sentinel_1, b"PURGE_VICTIM_1_KEEP").unwrap();
    fs::write(
        purge_victim_1.join("install-manifest.json"),
        b"{corrupt-external-manifest",
    )
    .unwrap();
    fs::write(
        purge_victim_1
            .join("credentials")
            .join("claude-desktop.token"),
        b"external-cred-stub",
    )
    .unwrap();
    let state_junc = iso1_local.join("patmat").join("state");
    let mk_state = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            state_junc.to_str().unwrap(),
            purge_victim_1.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cmd mklink /J for state dir");
    assert!(mk_state.status.success(), "mklink /J for state dir failed");

    let (ok_p1_dry, doc_p1_dry) = run_isolated_uninstall(
        &iso1_home,
        &iso1_appdata,
        &iso1_local,
        &iso1_patmat_home,
        &["--purge-data", "--dry-run"],
    );
    assert_unsafe_state_dir_blocked(ok_p1_dry, &doc_p1_dry, "mklink /J state_dir --dry-run");

    let (ok_p1, doc_p1) = run_isolated_uninstall(
        &iso1_home,
        &iso1_appdata,
        &iso1_local,
        &iso1_patmat_home,
        &["--purge-data"],
    );
    assert_unsafe_state_dir_blocked(ok_p1, &doc_p1, "mklink /J state_dir real purge");

    let (ok_p1_wait, doc_p1_wait) = run_isolated_uninstall(
        &iso1_home,
        &iso1_appdata,
        &iso1_local,
        &iso1_patmat_home,
        &["--purge-data", "--wait", "--wait-timeout", "2"],
    );
    assert_unsafe_state_dir_blocked(ok_p1_wait, &doc_p1_wait, "mklink /J state_dir --wait");

    // Non-purge preview must NEVER promise symlink-only unlink for an unsafe Windows state_dir.
    let (_ok_p1_nonpurge, doc_p1_nonpurge) = run_isolated_uninstall(
        &iso1_home,
        &iso1_appdata,
        &iso1_local,
        &iso1_patmat_home,
        &["--dry-run"],
    );
    let nonpurge_json = doc_p1_nonpurge.to_string();
    assert!(
        !nonpurge_json.contains("only unlinks the state directory symlink"),
        "non-purge Windows preview must not promise symlink-only unlink: {doc_p1_nonpurge}"
    );
    assert!(
        fs::symlink_metadata(&state_junc).is_ok(),
        "junction link itself must remain preserved"
    );
    assert_eq!(fs::read(&purge_sentinel_1).unwrap(), b"PURGE_VICTIM_1_KEEP");

    // 4b. Dangling NTFS junction (target deleted) -> STILL rejected fail-closed.
    fs::remove_dir_all(&purge_victim_1).unwrap();
    let (ok_dangling_j_dry, doc_dangling_j_dry) = run_isolated_uninstall(
        &iso1_home,
        &iso1_appdata,
        &iso1_local,
        &iso1_patmat_home,
        &["--purge-data", "--dry-run"],
    );
    assert_unsafe_state_dir_blocked(
        ok_dangling_j_dry,
        &doc_dangling_j_dry,
        "dangling junction --dry-run",
    );
    let (ok_dangling_j, doc_dangling_j) = run_isolated_uninstall(
        &iso1_home,
        &iso1_appdata,
        &iso1_local,
        &iso1_patmat_home,
        &["--purge-data"],
    );
    assert_unsafe_state_dir_blocked(ok_dangling_j, &doc_dangling_j, "dangling junction purge");
    assert!(
        fs::symlink_metadata(&state_junc).is_ok(),
        "dangling junction must remain preserved"
    );
    let _ = fs::remove_dir(&state_junc);

    // 4c. Directory symlink (`mklink /D`) & dangling directory symlink as state dir.
    //     May skip ONLY symlink creation when lacking Windows SeCreateSymbolicLinkPrivilege.
    let (iso_sym_home, iso_sym_appdata, iso_sym_local, iso_sym_patmat_home) =
        make_iso_dirs("iso-purge-state-sym");
    fs::create_dir_all(iso_sym_local.join("patmat")).unwrap();
    let sym_victim = tmp.path().join("purge-victim-sym");
    fs::create_dir_all(&sym_victim).unwrap();
    let sym_sentinel = sym_victim.join("SENTINEL.txt");
    fs::write(&sym_sentinel, b"PURGE_VICTIM_SYM_KEEP").unwrap();
    fs::write(
        sym_victim.join("install-manifest.json"),
        b"{corrupt-sym-manifest",
    )
    .unwrap();
    let state_sym = iso_sym_local.join("patmat").join("state");
    match std::os::windows::fs::symlink_dir(&sym_victim, &state_sym) {
        Ok(()) => {
            let (ok_sym_dry, doc_sym_dry) = run_isolated_uninstall(
                &iso_sym_home,
                &iso_sym_appdata,
                &iso_sym_local,
                &iso_sym_patmat_home,
                &["--purge-data", "--dry-run"],
            );
            assert_unsafe_state_dir_blocked(ok_sym_dry, &doc_sym_dry, "mklink /D --dry-run");

            let (ok_sym, doc_sym) = run_isolated_uninstall(
                &iso_sym_home,
                &iso_sym_appdata,
                &iso_sym_local,
                &iso_sym_patmat_home,
                &["--purge-data"],
            );
            assert_unsafe_state_dir_blocked(ok_sym, &doc_sym, "mklink /D real purge");
            assert!(
                fs::symlink_metadata(&state_sym).is_ok(),
                "directory symlink must remain preserved"
            );
            assert_eq!(fs::read(&sym_sentinel).unwrap(), b"PURGE_VICTIM_SYM_KEEP");

            // Dangling directory symlink (target removed).
            fs::remove_dir_all(&sym_victim).unwrap();
            let (ok_dsym_dry, doc_dsym_dry) = run_isolated_uninstall(
                &iso_sym_home,
                &iso_sym_appdata,
                &iso_sym_local,
                &iso_sym_patmat_home,
                &["--purge-data", "--dry-run"],
            );
            assert_unsafe_state_dir_blocked(
                ok_dsym_dry,
                &doc_dsym_dry,
                "dangling mklink /D --dry-run",
            );
            let (ok_dsym, doc_dsym) = run_isolated_uninstall(
                &iso_sym_home,
                &iso_sym_appdata,
                &iso_sym_local,
                &iso_sym_patmat_home,
                &["--purge-data"],
            );
            assert_unsafe_state_dir_blocked(ok_dsym, &doc_dsym, "dangling mklink /D purge");
            assert!(
                fs::symlink_metadata(&state_sym).is_ok(),
                "dangling directory symlink must remain preserved"
            );
            let _ = fs::remove_dir(&state_sym);
        }
        Err(e)
            if e.raw_os_error() == Some(1314)
                || e.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            eprintln!(
                "skipping mklink /D state_dir assertions: lacking Windows symlink privilege ({e})"
            );
        }
        Err(e) => panic!("unexpected error creating directory symlink for state_dir: {e}"),
    }

    // 4d. Ancestor directory (`%LOCALAPPDATA%\patmat`) is an NTFS junction pointing to external dir
    //     with corrupted `state\install-manifest.json` + sentinel -> rejected before reading manifest.
    let (iso_anc_home, iso_anc_appdata, iso_anc_local, iso_anc_patmat_home) =
        make_iso_dirs("iso-purge-ancestor-junc");
    let anc_victim = tmp.path().join("purge-victim-anc");
    fs::create_dir_all(anc_victim.join("state")).unwrap();
    let anc_sentinel = anc_victim.join("state").join("SENTINEL.txt");
    fs::write(&anc_sentinel, b"PURGE_VICTIM_ANC_KEEP").unwrap();
    fs::write(
        anc_victim.join("state").join("install-manifest.json"),
        b"{corrupt-ancestor-manifest",
    )
    .unwrap();
    let patmat_anc_junc = iso_anc_local.join("patmat");
    let mk_anc = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            patmat_anc_junc.to_str().unwrap(),
            anc_victim.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cmd mklink /J for ancestor dir");
    assert!(mk_anc.status.success(), "mklink /J for ancestor dir failed");

    let (ok_anc_dry, doc_anc_dry) = run_isolated_uninstall(
        &iso_anc_home,
        &iso_anc_appdata,
        &iso_anc_local,
        &iso_anc_patmat_home,
        &["--purge-data", "--dry-run"],
    );
    assert_unsafe_state_dir_blocked(ok_anc_dry, &doc_anc_dry, "ancestor junction --dry-run");

    let (ok_anc, doc_anc) = run_isolated_uninstall(
        &iso_anc_home,
        &iso_anc_appdata,
        &iso_anc_local,
        &iso_anc_patmat_home,
        &["--purge-data"],
    );
    assert_unsafe_state_dir_blocked(ok_anc, &doc_anc, "ancestor junction real purge");

    let (ok_anc_wait, doc_anc_wait) = run_isolated_uninstall(
        &iso_anc_home,
        &iso_anc_appdata,
        &iso_anc_local,
        &iso_anc_patmat_home,
        &["--purge-data", "--wait", "--wait-timeout", "2"],
    );
    assert_unsafe_state_dir_blocked(ok_anc_wait, &doc_anc_wait, "ancestor junction --wait");
    assert!(fs::symlink_metadata(&patmat_anc_junc).is_ok());
    assert_eq!(fs::read(&anc_sentinel).unwrap(), b"PURGE_VICTIM_ANC_KEEP");
    let _ = fs::remove_dir(&patmat_anc_junc);

    // 4e. State dir is a normal dir, but `daemon.lock` inside it is an NTFS junction:
    //     dry-run must NOT open/modify daemon.lock or victim, and real execution must still fail
    //     closed in `verify_purge_preconditions` (`personal:daemon_lock`).
    let (iso2_home, iso2_appdata, iso2_local, iso2_patmat_home) =
        make_iso_dirs("iso-purge-lock-junc");
    let iso2_state = iso2_local.join("patmat").join("state");
    fs::create_dir_all(&iso2_state).unwrap();
    let purge_victim_2 = tmp.path().join("purge-victim-2");
    fs::create_dir(&purge_victim_2).unwrap();
    let purge_sentinel_2 = purge_victim_2.join("SENTINEL.txt");
    fs::write(&purge_sentinel_2, b"PURGE_VICTIM_2_KEEP").unwrap();
    let lock_junc = iso2_state.join("daemon.lock");
    let mk_lock = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            lock_junc.to_str().unwrap(),
            purge_victim_2.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cmd mklink /J for daemon.lock");
    assert!(mk_lock.status.success(), "mklink /J for daemon.lock failed");

    let (ok_p2_dry, doc_p2_dry) = run_isolated_uninstall(
        &iso2_home,
        &iso2_appdata,
        &iso2_local,
        &iso2_patmat_home,
        &["--purge-data", "--dry-run"],
    );
    assert!(
        ok_p2_dry && doc_p2_dry["ok"] == true,
        "dry-run with normal state_dir must remain strictly read-only and not open daemon.lock: {doc_p2_dry}"
    );
    assert_eq!(fs::read(&purge_sentinel_2).unwrap(), b"PURGE_VICTIM_2_KEEP");

    let (ok_p2, doc_p2) = run_isolated_uninstall(
        &iso2_home,
        &iso2_appdata,
        &iso2_local,
        &iso2_patmat_home,
        &["--purge-data"],
    );
    assert!(
        !ok_p2 && doc_p2["ok"] == false,
        "uninstall --purge-data must refuse junction daemon.lock fail-closed: {doc_p2}"
    );
    assert_eq!(
        doc_p2["data"]["recovery_manifest"]["failed_step"], "personal:daemon_lock",
        "expected execution-side personal:daemon_lock failure for daemon.lock junction: {doc_p2}"
    );
    assert_eq!(
        doc_p2["data"]["recovery_manifest"]["applied_steps"],
        serde_json::json!([]),
        "no steps may apply before daemon.lock preflight check: {doc_p2}"
    );
    assert!(fs::symlink_metadata(&lock_junc).is_ok());
    assert_eq!(fs::read(&purge_sentinel_2).unwrap(), b"PURGE_VICTIM_2_KEEP");
    let _ = fs::remove_dir(&lock_junc);

    // 4f. Non-existent state dir -> allowed without false positive and never creates daemon.lock.
    let (iso_missing_home, iso_missing_appdata, iso_missing_local, iso_missing_patmat_home) =
        make_iso_dirs("iso-purge-missing-state");
    let missing_state = iso_missing_local.join("patmat").join("state");
    assert!(!missing_state.exists());
    let (ok_miss_dry, doc_miss_dry) = run_isolated_uninstall(
        &iso_missing_home,
        &iso_missing_appdata,
        &iso_missing_local,
        &iso_missing_patmat_home,
        &["--purge-data", "--dry-run"],
    );
    assert!(
        ok_miss_dry && doc_miss_dry["ok"] == true,
        "non-existent state_dir must not trigger false positive in dry-run: {doc_miss_dry}"
    );
    assert!(!missing_state.exists());
    assert!(!missing_state.join("daemon.lock").exists());

    let (ok_miss, doc_miss) = run_isolated_uninstall(
        &iso_missing_home,
        &iso_missing_appdata,
        &iso_missing_local,
        &iso_missing_patmat_home,
        &["--purge-data"],
    );
    assert!(
        ok_miss && doc_miss["ok"] == true,
        "non-existent state_dir must succeed on purge without creating daemon.lock: {doc_miss}"
    );
    assert!(!missing_state.exists());
    assert!(!missing_state.join("daemon.lock").exists());

    // 4g. Normal state dir -> dry-run plans purge without touching disk; real purge removes local data.
    let (iso_norm_home, iso_norm_appdata, iso_norm_local, iso_norm_patmat_home) =
        make_iso_dirs("iso-purge-normal-state");
    let norm_cfg = iso_norm_appdata.join("patmat");
    let norm_state = iso_norm_local.join("patmat").join("state");
    fs::create_dir_all(&norm_cfg).unwrap();
    fs::create_dir_all(&norm_state).unwrap();
    fs::write(norm_cfg.join("config.toml"), "# clean config\n").unwrap();
    fs::write(norm_state.join("local-note.txt"), b"remove-me").unwrap();

    let (ok_norm_dry, doc_norm_dry) = run_isolated_uninstall(
        &iso_norm_home,
        &iso_norm_appdata,
        &iso_norm_local,
        &iso_norm_patmat_home,
        &["--purge-data", "--dry-run"],
    );
    assert!(
        ok_norm_dry && doc_norm_dry["ok"] == true,
        "normal state_dir --purge-data --dry-run must succeed: {doc_norm_dry}"
    );
    assert!(
        doc_norm_dry["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == "personal:state" && i["action"] == "purge"),
        "expected personal:state purge item in dry-run: {doc_norm_dry}"
    );
    assert!(norm_state.join("local-note.txt").is_file());

    let (ok_norm, doc_norm) = run_isolated_uninstall(
        &iso_norm_home,
        &iso_norm_appdata,
        &iso_norm_local,
        &iso_norm_patmat_home,
        &["--purge-data"],
    );
    assert!(
        ok_norm && doc_norm["ok"] == true,
        "normal state_dir --purge-data must succeed: {doc_norm}"
    );
    assert!(!norm_state.exists(), "normal state_dir should be purged");
    assert!(!norm_cfg.exists(), "normal config_dir should be purged");
}

#[cfg(windows)]
#[test]
fn windows_native_fix28_dsh_bridge_private_dir_fail_closed_and_rollback() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    use std::thread;
    use std::time::Duration;

    use patmat::sys_windows::{
        apply_owner_only_dacl, create_private_dir_new_windows, verify_owner_only_path,
    };
    use patmat::transport_windows::WindowsIpcListener;

    let tmp = TempDir::new().unwrap();

    // Case A: `dsh_home` does not exist yet (created by dsh-bridge as Layer 1), while
    // `isolated_home` is a pre-existing NTFS junction (Layer 2). FIX-28 must fail closed,
    // roll back the newly created `dsh_home`, preserve the pre-existing junction + victim,
    // redact secrets from the returned JSON error, exit 1, and NEVER spawn `fake_dsh.cmd`.
    let rt_fail = tmp.path().join("bridge-fail-rt");
    create_private_dir_new_windows(&rt_fail).unwrap();
    apply_owner_only_dacl(&rt_fail).unwrap();
    let attach_fail = rt_fail.join("dsh-attach.sock");
    let token_file_fail = rt_fail.join("dsh.token");
    let secret_attach_token = "win-fix28-attach-secret-998877665544";
    let secret_api_key = "sk-fix28-canary-secret-112233445566";
    fs::write(&token_file_fail, format!("{secret_attach_token}\n")).unwrap();
    apply_owner_only_dacl(&token_file_fail).unwrap();

    let dsh_cwd = tmp.path().join("dsh-cwd");
    fs::create_dir_all(&dsh_cwd).unwrap();
    let new_dsh_home = tmp.path().join("fix28-new-dsh-home");
    let victim_dir = tmp.path().join("fix28-victim-dir");
    fs::create_dir(&victim_dir).unwrap();
    let victim_sentinel = victim_dir.join("KEEP.txt");
    fs::write(&victim_sentinel, b"DSH_VICTIM_INTACT").unwrap();
    let junc_iso_home = tmp.path().join("fix28-junc-iso-home");
    let mklink = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junc_iso_home.to_str().unwrap(),
            victim_dir.to_str().unwrap(),
        ])
        .output()
        .expect("spawn cmd mklink /J");
    assert!(mklink.status.success(), "mklink /J failed");

    let spawn_marker = tmp.path().join("dsh-must-not-spawn.marker");
    let fake_dsh_fail = tmp.path().join("fake_dsh_fail.cmd");
    fs::write(
        &fake_dsh_fail,
        format!(
            "@echo off\r\necho spawned > \"{}\"\r\nexit /b 0\r\n",
            spawn_marker.display()
        ),
    )
    .unwrap();

    let listener_fail = WindowsIpcListener::bind(&attach_fail).expect("bind fail listener");
    let ack_fail = serde_json::json!({
        "ok": true,
        "dsh_bin": fake_dsh_fail.to_string_lossy(),
        "dsh_home": new_dsh_home.to_string_lossy(),
        "isolated_home": junc_iso_home.to_string_lossy(),
        "deepseek_api_key": secret_api_key,
        "path": std::env::var("PATH").unwrap_or_default(),
    })
    .to_string();

    let srv_fail = thread::spawn(move || -> String {
        let (mut writer, ()) = listener_fail.accept().expect("accept fail bridge");
        let read_s = writer.try_clone().expect("clone server pipe");
        read_s
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut reader = BufReader::new(read_s);

        let mut hello_line = String::new();
        reader.read_line(&mut hello_line).unwrap();
        let hello: Value = serde_json::from_str(hello_line.trim()).unwrap();
        assert_eq!(hello["token"], secret_attach_token);

        writeln!(writer, "{ack_fail}").unwrap();
        writer.flush().unwrap();

        let mut err_line = String::new();
        reader.read_line(&mut err_line).unwrap();
        err_line
    });

    let fail_out = Command::new(patmat_bin())
        .args([
            "dsh-bridge",
            "--attach-socket",
            attach_fail.to_str().unwrap(),
            "--token-file",
            token_file_fail.to_str().unwrap(),
            "--cwd",
            dsh_cwd.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run patmat-rs dsh-bridge fail-closed");

    let err_line = srv_fail.join().expect("fail server thread");
    assert_eq!(
        fail_out.status.code(),
        Some(1),
        "dsh-bridge must exit 1 on junction isolated_home; stderr={}",
        String::from_utf8_lossy(&fail_out.stderr)
    );
    let err_doc: Value = serde_json::from_str(err_line.trim()).unwrap_or_else(|e| {
        panic!("expected JSON error line from dsh-bridge: {e}; raw={err_line}")
    });
    let err_msg = err_doc["error"]
        .as_str()
        .expect("dsh-bridge must return {\"error\": ...} on layer failure");
    assert!(!err_msg.is_empty());
    let stderr_text = String::from_utf8_lossy(&fail_out.stderr);
    for secret in [secret_attach_token, secret_api_key] {
        assert!(
            !err_msg.contains(secret),
            "secret leaked in JSON error: {err_msg}"
        );
        assert!(
            !stderr_text.contains(secret),
            "secret leaked in stderr: {stderr_text}"
        );
    }
    assert!(
        !spawn_marker.exists(),
        "dsh-bridge must NEVER spawn child executable after private dir failure"
    );
    assert!(
        !new_dsh_home.exists(),
        "dsh-bridge must roll back newly created dsh_home after Layer 2 failure"
    );
    assert!(
        junc_iso_home.exists(),
        "pre-existing junction must remain untouched"
    );
    assert_eq!(fs::read(&victim_sentinel).unwrap(), b"DSH_VICTIM_INTACT");
    let _ = fs::remove_dir(&junc_iso_home);

    // Case B: Fresh happy path creates all 6 Windows private layers (`dsh_home`, `isolated_home`,
    // `tmp`, `AppData`, `AppData\Roaming`, `AppData\Local`) with verified owner-only DACLs.
    let rt_ok = tmp.path().join("bridge-ok-rt");
    create_private_dir_new_windows(&rt_ok).unwrap();
    apply_owner_only_dacl(&rt_ok).unwrap();
    let attach_ok = rt_ok.join("dsh-attach.sock");
    let token_file_ok = rt_ok.join("dsh.token");
    let ok_token = "win-fix28-ok-token-0123456789abcdef";
    fs::write(&token_file_ok, format!("{ok_token}\n")).unwrap();
    apply_owner_only_dacl(&token_file_ok).unwrap();

    let ok_dsh_home = tmp.path().join("fix28-ok-dsh-home");
    let ok_iso_home = tmp.path().join("fix28-ok-iso-home");
    let fake_dsh_ok = tmp.path().join("fake_dsh_ok.cmd");
    fs::write(&fake_dsh_ok, "@echo off\r\necho FIX28_OK\r\nexit /b 0\r\n").unwrap();

    let listener_ok = WindowsIpcListener::bind(&attach_ok).expect("bind ok listener");
    let ack_ok = serde_json::json!({
        "ok": true,
        "dsh_bin": fake_dsh_ok.to_string_lossy(),
        "dsh_home": ok_dsh_home.to_string_lossy(),
        "isolated_home": ok_iso_home.to_string_lossy(),
        "path": std::env::var("PATH").unwrap_or_default(),
    })
    .to_string();

    let srv_ok = thread::spawn(move || {
        let (mut writer, ()) = listener_ok.accept().expect("accept ok bridge");
        let read_s = writer.try_clone().expect("clone ok pipe");
        read_s
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut reader = BufReader::new(read_s);

        let mut hello_line = String::new();
        reader.read_line(&mut hello_line).unwrap();
        writeln!(writer, "{ack_ok}").unwrap();
        writer.flush().unwrap();

        let mut info_line = String::new();
        reader.read_line(&mut info_line).unwrap();
        let info: Value = serde_json::from_str(info_line.trim()).unwrap();
        assert_eq!(info["profile"], "acp");

        writeln!(writer, "{{\"bound\":true}}").unwrap();
        writer.flush().unwrap();
    });

    let ok_out = Command::new(patmat_bin())
        .args([
            "dsh-bridge",
            "--attach-socket",
            attach_ok.to_str().unwrap(),
            "--token-file",
            token_file_ok.to_str().unwrap(),
            "--cwd",
            dsh_cwd.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run patmat-rs dsh-bridge happy path");
    srv_ok.join().expect("ok server thread");
    assert!(
        ok_out.status.success(),
        "dsh-bridge happy path failed (exit={:?}): stderr={}",
        ok_out.status.code(),
        String::from_utf8_lossy(&ok_out.stderr)
    );

    for layer in [
        ok_dsh_home.clone(),
        ok_iso_home.clone(),
        ok_dsh_home.join("tmp"),
        ok_iso_home.join("AppData"),
        ok_iso_home.join("AppData").join("Roaming"),
        ok_iso_home.join("AppData").join("Local"),
    ] {
        verify_owner_only_path(&layer, "dsh").unwrap_or_else(|e| {
            panic!(
                "dsh-bridge layer {} failed owner-only DACL check: {e}",
                layer.display()
            )
        });
    }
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
            #[cfg(windows)]
            {
                fs::create_dir_all(home.join("AppData").join("Roaming")).unwrap();
                fs::create_dir_all(home.join("AppData").join("Local")).unwrap();
                for d in [&config_dir, &state_dir, &runtime_dir] {
                    patmat::sys_windows::apply_owner_only_dacl(d).unwrap();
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
            c.env_remove("HERDR_PANE_ID");
            c.env_remove("HERDR_SOCKET_PATH");
            c.env_remove("HERDR_CONFIG_PATH");
            c.env_remove("HERDR_APP_HOME");
            c.env_remove("HC_TERMINAL_ID");
            c.env_remove("PATMAT_LOGIN_SESSION_ID");
            c.env_remove("PATMAT_SHIM_PATH");
            c.env_remove("PATMAT_BIN");
            c.env_remove("PATMAT_REF");
            c.env_remove("PATMAT_TEST_RESTRICT_DIRECT_IPC");
            c.env_remove("PATMAT_DESKTOP_PROBE_ROOT");
            c.env_remove("PATMAT_DESKTOP_APPS_DIR");
            c.env_remove("MOCK_STATE");
            c
        }

        fn run_json_with_stdin(
            &self,
            args: &[&str],
            extra_env: &[(&str, &str)],
            stdin_body: Option<&str>,
        ) -> (bool, Value) {
            use std::io::Write;
            use std::process::Stdio;

            let mut c = self.cmd(args);
            for (k, v) in extra_env {
                c.env(k, v);
            }
            let out = if let Some(body) = stdin_body {
                c.stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let mut child = c.spawn().expect("spawn patmat-rs");
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(body.as_bytes())
                    .unwrap();
                drop(child.stdin.take());
                child.wait_with_output().expect("wait patmat-rs")
            } else {
                c.output().expect("run patmat-rs")
            };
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

    /// FIX-23 (M6): Full authenticated positive roundtrip covering ALL 13 management CLI
    /// operations (`who`, `start`, `rename`, `send`, `ask` + peer `reply`, `result`, `tasks`,
    /// `peek`, `answer`, `cancel` positive+negative, `interrupt`, `resolve-delivery`, and `close`
    /// busy-preview + `--force --confirm-snapshot` + direct idle close) across Unix and native
    /// Windows (including NTFS-safe filenames, Named Pipe / Unix IPC, and Windows `.cmd` launcher).
    #[test]
    fn management_cli_thirteen_ops_authenticated_positive_roundtrip() {
        let sb = IsolatedDaemonSandbox::new();
        let mock_bin = sb._tmp.path().join("mock-herdr13-bin");
        let mock_state = sb._tmp.path().join("mock-herdr13-state");
        let work_cwd = sb._tmp.path().join("cwd-work");
        fs::create_dir_all(&mock_bin).unwrap();
        fs::create_dir_all(&mock_state).unwrap();
        fs::create_dir_all(&work_cwd).unwrap();

        let mock_sock = sb._tmp.path().join("mock-herdr13.sock");
        let work_cwd_str = work_cwd.to_string_lossy().into_owned();
        let make_agent = |pane: &str, name: &str, status: &str, seq: i64, tab: &str, sid: &str| {
            json!({
                "pane_id": pane,
                "name": name,
                "agent": "claude",
                "agent_status": status,
                "cwd": work_cwd_str,
                "tab_id": tab,
                "terminal_id": format!("term_{sid}"),
                "state_change_seq": seq,
                "agent_session": {
                    "agent": "claude",
                    "source": "herdr:claude",
                    "kind": "id",
                    "value": sid
                },
                "tokens": { "name": name, "short": name }
            })
        };

        let p1_idle = make_agent("w1:p1", "web", "idle", 1, "t1", "sess-web");
        let p2_idle = make_agent("w1:p2", "db", "idle", 1, "t2", "sess-db");
        let p3_lead = make_agent("w1:p3", "lead", "idle", 1, "t3", "sess-lead");
        let p3_lead_v2 = make_agent("w1:p3", "lead-v2", "idle", 2, "t3", "sess-lead");

        let write_json_file = |name: &str, val: &Value| {
            fs::write(mock_state.join(name), serde_json::to_string(val).unwrap()).unwrap();
        };

        write_json_file(
            "sessions.json",
            &json!({
                "sessions": [{
                    "name": "win13",
                    "socket_path": mock_sock.to_string_lossy(),
                    "running": true,
                    "private_relay": "permitted"
                }]
            }),
        );
        write_json_file("agent_p1.json", &json!({ "result": { "agent": p1_idle } }));
        write_json_file("agent_p2.json", &json!({ "result": { "agent": p2_idle } }));
        write_json_file(
            "agent_p3_initial.json",
            &json!({ "result": { "agent": p3_lead } }),
        );
        write_json_file(
            "agent_p3_renamed.json",
            &json!({ "result": { "agent": p3_lead_v2 } }),
        );
        write_json_file(
            "agents.json",
            &json!({ "result": { "agents": [p1_idle, p2_idle] } }),
        );
        write_json_file(
            "agents_with_p3.json",
            &json!({ "result": { "agents": [p1_idle, p2_idle, p3_lead] } }),
        );
        write_json_file(
            "agents_renamed.json",
            &json!({ "result": { "agents": [p1_idle, p2_idle, p3_lead_v2] } }),
        );
        fs::write(
            mock_state.join("screen_p1.txt"),
            "\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n",
        )
        .unwrap();
        fs::write(
            mock_state.join("screen_p2.txt"),
            "\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n",
        )
        .unwrap();
        fs::write(
            mock_state.join("screen_p3.txt"),
            "\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n",
        )
        .unwrap();

        #[cfg(unix)]
        let path_env = {
            use std::os::unix::fs::PermissionsExt;
            let script = mock_bin.join("herdr");
            fs::write(
                &script,
                r#"#!/bin/sh
state="${MOCK_STATE:?}"
case "$1" in
  --version) printf 'herdr 0.9.5-mock\n' ;;
  session) cat "$state/sessions.json" ;;
  workspace) printf '{"result":{"workspaces":[{"workspace_id":"ws1","focused":true}]}}\n' ;;
  tab)
    case "$2" in
      create) printf '{"result":{"tab":{"tab_id":"t3","pane_count":1},"root_pane":{"pane_id":"w1:p3"}}}\n' ;;
      get) printf '{"result":{"tab":{"tab_id":"t3","pane_count":1,"panes":[{"pane_id":"w1:p3"}]}}}\n' ;;
      rename) printf '{"result":{"ok":true}}\n' ;;
      close)
        printf 'tab:%s\n' "$3" >>"$state/closes.log"
        if [ -f "$state/agents_after_close_p3.json" ]; then
          cp "$state/agents_after_close_p3.json" "$state/agents.json"
          rm -f "$state/agent_p3.json"
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
      *) exit 1 ;;
    esac
    ;;
  pane)
    case "$2" in
      get) printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"ws1"}}}\n' "$3" ;;
      report-metadata) printf '{"result":{"ok":true}}\n' ;;
      close)
        printf 'pane:%s\n' "$3" >>"$state/closes.log"
        if [ "$3" = "w1:p3" ] && [ -f "$state/agents_after_close_p3.json" ]; then
          cp "$state/agents_after_close_p3.json" "$state/agents.json"
          rm -f "$state/agent_p3.json"
        fi
        if [ "$3" = "w1:p1" ] && [ -f "$state/agents_after_close_p1.json" ]; then
          cp "$state/agents_after_close_p1.json" "$state/agents.json"
          rm -f "$state/agent_p1.json"
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
      *) exit 1 ;;
    esac
    ;;
  agent)
    case "$2" in
      list) cat "$state/agents.json" ;;
      get)
        case "$3" in
          w1:p1|web) [ -f "$state/agent_p1.json" ] && cat "$state/agent_p1.json" || exit 1 ;;
          w1:p2|db) [ -f "$state/agent_p2.json" ] && cat "$state/agent_p2.json" || exit 1 ;;
          w1:p3|lead|lead-v2) [ -f "$state/agent_p3.json" ] && cat "$state/agent_p3.json" || exit 1 ;;
          *) exit 1 ;;
        esac
        ;;
      start)
        cp "$state/agent_p3_initial.json" "$state/agent_p3.json"
        cp "$state/agents_with_p3.json" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
      rename)
        cp "$state/agent_p3_renamed.json" "$state/agent_p3.json"
        cp "$state/agents_renamed.json" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
      read)
        case "$3" in
          w1:p1|web) cat "$state/screen_p1.txt" ;;
          w1:p2|db) cat "$state/screen_p2.txt" ;;
          w1:p3|lead|lead-v2) cat "$state/screen_p3.txt" ;;
          *) printf '› \n' ;;
        esac
        ;;
      prompt)
        pane="$3"
        if [ "$pane" = "w1:p2" ] && [ -f "$state/lost_ack_p2.flag" ]; then
          rm -f "$state/lost_ack_p2.flag"
          printf 'truncated-non-json\n'
          exit 0
        fi
        printf '%s\n' "$pane" >>"$state/deliveries.log"
        printf '{"result":{"ok":true,"agent_status":"working"}}\n'
        ;;
      send-keys)
        pane="$3"
        key="$4"
        printf '%s %s\n' "$pane" "$key" >>"$state/keys.log"
        if [ "$pane" = "w1:p1" ] && [ -f "$state/after_keys_agent_p1.json" ]; then
          cp "$state/after_keys_agent_p1.json" "$state/agent_p1.json"
          rm -f "$state/after_keys_agent_p1.json"
        fi
        if [ "$pane" = "w1:p1" ] && [ -f "$state/after_keys_agents.json" ]; then
          cp "$state/after_keys_agents.json" "$state/agents.json"
          rm -f "$state/after_keys_agents.json"
        fi
        if [ "$pane" = "w1:p1" ] && [ -f "$state/after_keys_screen_p1.txt" ]; then
          cp "$state/after_keys_screen_p1.txt" "$state/screen_p1.txt"
          rm -f "$state/after_keys_screen_p1.txt"
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
      *) exit 1 ;;
    esac
    ;;
  *) exit 1 ;;
esac
"#,
            )
            .unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            format!("{}:/usr/bin:/bin", mock_bin.display())
        };

        #[cfg(windows)]
        let path_env = {
            // Compile a tiny native `herdr.exe` mock instead of `herdr.cmd` because Rust >= 1.77.2
            // (CVE-2024-24576) rejects multi-line `\n` arguments passed to `.cmd`/`.bat` files,
            // whereas real Windows `herdr.exe` is a native executable that accepts multi-line
            // `[pat&mat ...]` prompt envelopes cleanly.
            let mock_src = mock_bin.join("herdr_mock.rs");
            let mock_exe = mock_bin.join("herdr.exe");
            fs::write(
                &mock_src,
                r###"use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_file(path: &PathBuf) -> ExitCode {
    match fs::read(path) {
        Ok(bytes) => {
            let _ = std::io::stdout().write_all(&bytes);
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::FAILURE,
    }
}

fn append_line(path: &PathBuf, line: &str) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{line}");
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let a1 = args.get(1).map(String::as_str).unwrap_or("");
    let a2 = args.get(2).map(String::as_str).unwrap_or("");
    let a3 = args.get(3).map(String::as_str).unwrap_or("");
    let a4 = args.get(4).map(String::as_str).unwrap_or("");

    if a1 == "--version" {
        println!("herdr 0.9.5-mock");
        return ExitCode::SUCCESS;
    }

    let state = match env::var("MOCK_STATE") {
        Ok(s) if !s.is_empty() => PathBuf::from(s),
        _ => return ExitCode::FAILURE,
    };

    match a1 {
        "session" => print_file(&state.join("sessions.json")),
        "workspace" => {
            println!(r#"{{"result":{{"workspaces":[{{"workspace_id":"ws1","focused":true}}]}}}}"#);
            ExitCode::SUCCESS
        }
        "tab" => match a2 {
            "create" => {
                println!(r#"{{"result":{{"tab":{{"tab_id":"t3","pane_count":1}},"root_pane":{{"pane_id":"w1:p3"}}}}}}"#);
                ExitCode::SUCCESS
            }
            "get" => {
                println!(r#"{{"result":{{"tab":{{"tab_id":"t3","pane_count":1,"panes":[{{"pane_id":"w1:p3"}}]}}}}"#);
                ExitCode::SUCCESS
            }
            "rename" => {
                println!(r#"{{"result":{{"ok":true}}}}"#);
                ExitCode::SUCCESS
            }
            "close" => {
                append_line(&state.join("closes.log"), &format!("tab:{a3}"));
                let after = state.join("agents_after_close_p3.json");
                if after.exists() {
                    let _ = fs::copy(&after, state.join("agents.json"));
                    let _ = fs::remove_file(state.join("agent_p3.json"));
                }
                println!(r#"{{"result":{{"ok":true}}}}"#);
                ExitCode::SUCCESS
            }
            _ => ExitCode::FAILURE,
        },
        "pane" => match a2 {
            "get" => {
                println!(r#"{{"result":{{"pane":{{"pane_id":"{a3}","workspace_id":"ws1"}}}}}}"#);
                ExitCode::SUCCESS
            }
            "report-metadata" => {
                println!(r#"{{"result":{{"ok":true}}}}"#);
                ExitCode::SUCCESS
            }
            "close" => {
                append_line(&state.join("closes.log"), &format!("pane:{a3}"));
                if a3 == "w1:p3" {
                    let after = state.join("agents_after_close_p3.json");
                    if after.exists() {
                        let _ = fs::copy(&after, state.join("agents.json"));
                        let _ = fs::remove_file(state.join("agent_p3.json"));
                    }
                }
                if a3 == "w1:p1" {
                    let after = state.join("agents_after_close_p1.json");
                    if after.exists() {
                        let _ = fs::copy(&after, state.join("agents.json"));
                        let _ = fs::remove_file(state.join("agent_p1.json"));
                    }
                }
                println!(r#"{{"result":{{"ok":true}}}}"#);
                ExitCode::SUCCESS
            }
            _ => ExitCode::FAILURE,
        },
        "agent" => match a2 {
            "list" => print_file(&state.join("agents.json")),
            "get" => match a3 {
                "w1:p1" | "web" => print_file(&state.join("agent_p1.json")),
                "w1:p2" | "db" => print_file(&state.join("agent_p2.json")),
                "w1:p3" | "lead" | "lead-v2" => print_file(&state.join("agent_p3.json")),
                _ => ExitCode::FAILURE,
            },
            "start" => {
                let _ = fs::copy(state.join("agent_p3_initial.json"), state.join("agent_p3.json"));
                let _ = fs::copy(state.join("agents_with_p3.json"), state.join("agents.json"));
                println!(r#"{{"result":{{"ok":true}}}}"#);
                ExitCode::SUCCESS
            }
            "rename" => {
                let _ = fs::copy(state.join("agent_p3_renamed.json"), state.join("agent_p3.json"));
                let _ = fs::copy(state.join("agents_renamed.json"), state.join("agents.json"));
                println!(r#"{{"result":{{"ok":true}}}}"#);
                ExitCode::SUCCESS
            }
            "read" => match a3 {
                "w1:p1" | "web" => print_file(&state.join("screen_p1.txt")),
                "w1:p2" | "db" => print_file(&state.join("screen_p2.txt")),
                "w1:p3" | "lead" | "lead-v2" => print_file(&state.join("screen_p3.txt")),
                _ => ExitCode::FAILURE,
            },
            "prompt" => {
                let lost = state.join("lost_ack_p2.flag");
                if a3 == "w1:p2" && lost.exists() {
                    let _ = fs::remove_file(&lost);
                    println!("truncated-non-json");
                    return ExitCode::SUCCESS;
                }
                append_line(&state.join("deliveries.log"), a3);
                println!(r#"{{"result":{{"ok":true,"agent_status":"working"}}}}"#);
                ExitCode::SUCCESS
            }
            "send-keys" => {
                append_line(&state.join("keys.log"), &format!("{a3} {a4}"));
                if a3 == "w1:p1" {
                    let p1_after = state.join("after_keys_agent_p1.json");
                    if p1_after.exists() {
                        let _ = fs::copy(&p1_after, state.join("agent_p1.json"));
                        let _ = fs::remove_file(&p1_after);
                    }
                    let all_after = state.join("after_keys_agents.json");
                    if all_after.exists() {
                        let _ = fs::copy(&all_after, state.join("agents.json"));
                        let _ = fs::remove_file(&all_after);
                    }
                    let scr_after = state.join("after_keys_screen_p1.txt");
                    if scr_after.exists() {
                        let _ = fs::copy(&scr_after, state.join("screen_p1.txt"));
                        let _ = fs::remove_file(&scr_after);
                    }
                }
                println!(r#"{{"result":{{"ok":true}}}}"#);
                ExitCode::SUCCESS
            }
            _ => ExitCode::FAILURE,
        },
        _ => ExitCode::FAILURE,
    }
}
"###,
            )
            .unwrap();
            let rustc =
                std::env::var_os("RUSTC").unwrap_or_else(|| std::ffi::OsString::from("rustc"));
            let compile_out = Command::new(&rustc)
                .args([
                    "--edition=2021",
                    "-o",
                    mock_exe.to_str().unwrap(),
                    mock_src.to_str().unwrap(),
                ])
                .output()
                .expect("invoke rustc to build native Windows mock herdr.exe");
            assert!(
                compile_out.status.success(),
                "failed to compile mock herdr.exe: stdout={} stderr={}",
                String::from_utf8_lossy(&compile_out.stdout),
                String::from_utf8_lossy(&compile_out.stderr)
            );
            let _ = fs::remove_file(&mock_src);
            format!(
                "{};{}",
                mock_bin.display(),
                std::env::var("PATH").unwrap_or_default()
            )
        };

        let mock_state_str = mock_state.to_string_lossy().into_owned();
        let host_env = [
            ("PATH", path_env.as_str()),
            ("MOCK_STATE", mock_state_str.as_str()),
        ];

        let (ok_daemon, daemon_doc) = sb.run_json(&["daemon", "start", "--json"], &host_env);
        assert!(ok_daemon, "daemon start failed: {daemon_doc}");

        fs::write(
            sb.state_dir.join("test_auth_policy.json"),
            serde_json::to_vec(&json!({ "mode": "approve" })).unwrap(),
        )
        .unwrap();

        // 1. list_agents (`manage who`)
        let (ok_who, who) = sb.run_json(&["manage", "who", "--json"], &host_env);
        assert!(ok_who, "1. manage who failed: {who}");
        assert!(
            who["data"]["sessions"]
                .as_array()
                .is_some_and(|s| !s.is_empty()),
            "manage who must return live sessions: {who}"
        );

        // On native Windows, also verify the bundled `scripts/patmat.cmd` launcher executes `manage who`!
        #[cfg(windows)]
        {
            let cmd_launcher = sb._tmp.path().join("patmat.cmd");
            fs::copy(repo_root().join("scripts/patmat.cmd"), &cmd_launcher).unwrap();
            let bin_str = patmat_bin().to_string_lossy().into_owned();
            let mut cmd_proc = Command::new("cmd.exe");
            cmd_proc
                .args([
                    "/C",
                    cmd_launcher.to_str().unwrap(),
                    "manage",
                    "who",
                    "--json",
                ])
                .env("PATMAT_BIN", &bin_str)
                .env("HOME", &sb.home)
                .env("USERPROFILE", &sb.home)
                .env("PATMAT_TEST_MODE", "1")
                .env("PATMAT_CONFIG_DIR", &sb.config_dir)
                .env("PATMAT_STATE_DIR", &sb.state_dir)
                .env("PATMAT_INSTALL_STATE_DIR", &sb.state_dir)
                .env("PATMAT_RUNTIME_DIR", &sb.runtime_dir)
                .env("PATMAT_SOCKET", &sb.socket_path)
                .env("PATMAT_SERVICE_DIR", &sb.service_dir)
                .env("PATH", &path_env)
                .env("MOCK_STATE", &mock_state_str);
            let cmd_out = cmd_proc.output().expect("run patmat.cmd manage who");
            assert!(
                cmd_out.status.success(),
                "patmat.cmd manage who failed: stdout={} stderr={}",
                String::from_utf8_lossy(&cmd_out.stdout),
                String::from_utf8_lossy(&cmd_out.stderr)
            );
            let cmd_val: Value = serde_json::from_slice(&cmd_out.stdout).unwrap();
            assert_eq!(cmd_val["ok"], true);
        }

        // 2. start_agent (`manage start`)
        let (ok_start, started) = sb.run_json(
            &[
                "manage",
                "start",
                "--host",
                "herdr",
                "--session",
                "win13",
                "--cwd",
                &work_cwd_str,
                "claude",
                "--full-name",
                "lead",
                "--no-prompt",
                "--json",
            ],
            &host_env,
        );
        assert!(ok_start, "2. manage start failed: {started}");
        assert_eq!(started["data"]["pane_id"], "w1:p3");
        let lead_inst_id = started["data"]["instance_id"].as_str().unwrap().to_string();

        // 3. rename_agent (`manage rename`) — name changes while instance_id stays identical!
        let (ok_rename, renamed) = sb.run_json(
            &[
                "manage",
                "rename",
                "herdr/win13/lead@w1:p3",
                "lead-v2",
                "--json",
            ],
            &host_env,
        );
        assert!(ok_rename, "3. manage rename failed: {renamed}");
        assert_eq!(renamed["data"]["instance_id"], lead_inst_id);
        assert_eq!(renamed["data"]["full_name"], "lead-v2");

        // 4. send_message (`manage send`)
        let (ok_send, sent) = sb.run_json_with_stdin(
            &[
                "manage",
                "send",
                "herdr/win13/web@w1:p1",
                "-s",
                "win13 send",
                "--json",
            ],
            &host_env,
            Some("Audit health endpoint"),
        );
        assert!(ok_send, "4. manage send failed: {sent}");
        assert!(sent["data"]["operation_id"].as_str().is_some());

        // 5. ask_agent (`manage ask`) + real peer `patmat reply`
        let (ok_ask, asked) = sb.run_json_with_stdin(
            &[
                "manage",
                "ask",
                "herdr/win13/db@w1:p2",
                "-s",
                "win13 ask",
                "--json",
            ],
            &host_env,
            Some("Verify migrations"),
        );
        assert!(ok_ask, "5. manage ask failed: {asked}");
        let ask_id = asked["data"]["id"].as_str().unwrap().to_string();

        let p2_env = [
            ("PATH", path_env.as_str()),
            ("MOCK_STATE", mock_state_str.as_str()),
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p2"),
        ];
        let (ok_rep, rep_doc) = sb.run_json_with_stdin(
            &["reply", &ask_id, "--json"],
            &p2_env,
            Some("migrations verified"),
        );
        assert!(ok_rep, "5b. peer reply failed: {rep_doc}");

        // 6. get_result (`manage result`)
        let (ok_res, res_doc) = sb.run_json(&["manage", "result", &ask_id, "--json"], &host_env);
        assert!(ok_res, "6. manage result failed: {res_doc}");
        assert_eq!(res_doc["data"]["answer"], "answered");
        assert_eq!(res_doc["data"]["reply"]["body"], "migrations verified");

        // 7. list_tasks (`manage tasks`)
        let (ok_tasks, tasks_doc) = sb.run_json(&["manage", "tasks", "--json"], &host_env);
        assert!(ok_tasks, "7. manage tasks failed: {tasks_doc}");
        assert!(
            tasks_doc["data"]["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["id"] == ask_id),
            "manage tasks must include {ask_id}: {tasks_doc}"
        );

        // 8. peek_agent (`manage peek`) on recognized blocking approval dialog -> gets prompt_id
        let p1_blocked = make_agent("w1:p1", "web", "blocked", 2, "t1", "sess-web");
        let p1_working = make_agent("w1:p1", "web", "working", 3, "t1", "sess-web");
        let p1_idle_after = make_agent("w1:p1", "web", "idle", 4, "t1", "sess-web");
        write_json_file(
            "agent_p1.json",
            &json!({ "result": { "agent": p1_blocked } }),
        );
        write_json_file(
            "agents.json",
            &json!({ "result": { "agents": [p1_blocked, p2_idle, p3_lead_v2] } }),
        );
        fs::write(
            mock_state.join("screen_p1.txt"),
            "Do you want to run `cargo test`?\n› 1. Allow once\n  2. Deny\nEnter to select · Esc to cancel\n",
        )
        .unwrap();
        let (ok_peek, peek_doc) = sb.run_json(
            &[
                "manage",
                "peek",
                "herdr/win13/web@w1:p1",
                "--lines",
                "20",
                "--json",
            ],
            &host_env,
        );
        assert!(ok_peek, "8. manage peek failed: {peek_doc}");
        let prompt_id = peek_doc["data"]["blocking"]["prompt_id"]
            .as_str()
            .expect("manage peek must issue one-shot prompt_id")
            .to_string();

        // 9. answer_dialog (`manage answer`) consumes prompt_id ONCE and unblocks!
        write_json_file(
            "after_keys_agent_p1.json",
            &json!({ "result": { "agent": p1_working } }),
        );
        write_json_file(
            "after_keys_agents.json",
            &json!({ "result": { "agents": [p1_working, p2_idle, p3_lead_v2] } }),
        );
        fs::write(
            mock_state.join("after_keys_screen_p1.txt"),
            "Approved and continuing...\n",
        )
        .unwrap();
        let (ok_ans, ans_doc) = sb.run_json(
            &[
                "manage",
                "answer",
                "herdr/win13/web@w1:p1",
                "--prompt-id",
                &prompt_id,
                "--choice",
                "1",
                "--json",
            ],
            &host_env,
        );
        assert!(ok_ans, "9. manage answer failed: {ans_doc}");
        assert_eq!(ans_doc["data"]["status"], "unblocked");
        // Replay MUST fail with operation_conflict!
        let (ok_ans_rep, ans_rep_doc) = sb.run_json(
            &[
                "manage",
                "answer",
                "herdr/win13/web@w1:p1",
                "--prompt-id",
                &prompt_id,
                "--choice",
                "1",
                "--json",
            ],
            &host_env,
        );
        assert!(!ok_ans_rep);
        assert_eq!(ans_rep_doc["error"]["code"], "operation_conflict");

        // 10. cancel_task (`manage cancel`) — positive on queued item + negative on answered item!
        let delivs_before_q = fs::read_to_string(mock_state.join("deliveries.log"))
            .unwrap_or_default()
            .lines()
            .count();
        let (ok_qask, qask_doc) = sb.run_json_with_stdin(
            &[
                "manage",
                "ask",
                "herdr/win13/web@w1:p1",
                "-s",
                "queued cancel",
                "--json",
            ],
            &host_env,
            Some("Cancel before delivery"),
        );
        assert!(ok_qask, "10a. queued ask failed: {qask_doc}");
        assert_eq!(qask_doc["data"]["delivery"], "queued");
        let queued_id = qask_doc["data"]["id"].as_str().unwrap().to_string();

        let (ok_can, can_doc) = sb.run_json(&["manage", "cancel", &queued_id, "--json"], &host_env);
        assert!(ok_can, "10b. manage cancel queued failed: {can_doc}");
        let delivs_after_q = fs::read_to_string(mock_state.join("deliveries.log"))
            .unwrap_or_default()
            .lines()
            .count();
        assert_eq!(
            delivs_after_q, delivs_before_q,
            "cancelled queued item must never be delivered"
        );
        let (ok_can_neg, can_neg_doc) =
            sb.run_json(&["manage", "cancel", &ask_id, "--json"], &host_env);
        assert!(!ok_can_neg);
        assert_eq!(can_neg_doc["error"]["code"], "cannot_cancel");

        // 11. interrupt_agent (`manage interrupt`) on working w1:p1 -> transitions cleanly to idle!
        write_json_file(
            "after_keys_agent_p1.json",
            &json!({ "result": { "agent": p1_idle_after } }),
        );
        write_json_file(
            "after_keys_agents.json",
            &json!({ "result": { "agents": [p1_idle_after, p2_idle, p3_lead_v2] } }),
        );
        fs::write(
            mock_state.join("after_keys_screen_p1.txt"),
            "\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n",
        )
        .unwrap();
        let (ok_int, int_doc) = sb.run_json(
            &["manage", "interrupt", "herdr/win13/web@w1:p1", "--json"],
            &host_env,
        );
        assert!(ok_int, "11. manage interrupt failed: {int_doc}");
        assert_eq!(int_doc["data"]["stop_status"], "interrupted");

        // 12. resolve_delivery (`manage resolve-delivery`) on a genuine `delivery_unknown` item!
        fs::write(mock_state.join("lost_ack_p2.flag"), "1").unwrap();
        let (_ok_unk, unk_doc) = sb.run_json_with_stdin(
            &[
                "manage",
                "send",
                "herdr/win13/db@w1:p2",
                "-s",
                "win13 lost ack",
                "--json",
            ],
            &host_env,
            Some("Simulate lost ack"),
        );
        let unk_id = unk_doc["data"]["id"]
            .as_str()
            .or_else(|| unk_doc["error"]["request_id"].as_str())
            .expect("delivery_unknown must return request_id")
            .to_string();
        let (ok_resv, resv_doc) = sb.run_json(
            &[
                "manage",
                "resolve-delivery",
                &unk_id,
                "--action",
                "abandon",
                "--note",
                "verified in M6 13-op roundtrip",
                "--json",
            ],
            &host_env,
        );
        assert!(ok_resv, "12. manage resolve-delivery failed: {resv_doc}");

        // 13. close_agent (`manage close`): busy refusal -> confirm_snapshot_id -> forced close,
        //     plus direct idle close on w1:p1!
        let p3_working = make_agent("w1:p3", "lead-v2", "working", 3, "t3", "sess-lead");
        write_json_file(
            "agent_p3.json",
            &json!({ "result": { "agent": p3_working } }),
        );
        write_json_file(
            "agents.json",
            &json!({ "result": { "agents": [p1_idle_after, p2_idle, p3_working] } }),
        );
        write_json_file(
            "agents_after_close_p3.json",
            &json!({ "result": { "agents": [p1_idle_after, p2_idle] } }),
        );
        write_json_file(
            "agents_after_close_p1.json",
            &json!({ "result": { "agents": [p2_idle] } }),
        );

        let (ok_c_ref, c_ref_doc) = sb.run_json(
            &["manage", "close", "herdr/win13/lead-v2@w1:p3", "--json"],
            &host_env,
        );
        assert!(!ok_c_ref, "busy close without --force must refuse");
        assert_eq!(c_ref_doc["error"]["code"], "operation_conflict");
        let snap_id = c_ref_doc["data"]["confirm_snapshot_id"]
            .as_str()
            .expect("busy close refusal must emit confirm_snapshot_id")
            .to_string();

        let (ok_c_force, c_force_doc) = sb.run_json(
            &[
                "manage",
                "close",
                "herdr/win13/lead-v2@w1:p3",
                "--force",
                "--confirm-snapshot",
                &snap_id,
                "--json",
            ],
            &host_env,
        );
        assert!(ok_c_force, "13a. forced close failed: {c_force_doc}");

        let (ok_c_idle, c_idle_doc) = sb.run_json(
            &["manage", "close", "herdr/win13/web@w1:p1", "--json"],
            &host_env,
        );
        assert!(ok_c_idle, "13b. direct idle close failed: {c_idle_doc}");
    }

    /// Install a zero-dependency cross-platform mock `herdr` (`herdr.cmd` on Windows, POSIX `herdr`
    /// on Unix) plus static JSON fixtures inside `sb._tmp`, returning `(mock_path_env, mock_state)`.
    fn install_cross_platform_mock_herdr(sb: &IsolatedDaemonSandbox) -> (String, String) {
        let mock_bin = sb._tmp.path().join("mock-herdr-bin");
        let mock_state = sb._tmp.path().join("mock-herdr-state");
        let web_cwd = sb._tmp.path().join("cwd-web");
        let db_cwd = sb._tmp.path().join("cwd-db");
        fs::create_dir_all(&mock_bin).unwrap();
        fs::create_dir_all(&mock_state).unwrap();
        fs::create_dir_all(&web_cwd).unwrap();
        fs::create_dir_all(&db_cwd).unwrap();

        let mock_sock = sb._tmp.path().join("mock-herdr.sock");
        let sessions = json!({
            "sessions": [{
                "name": "win-test",
                "socket_path": mock_sock.to_string_lossy(),
                "running": true,
                "private_relay": "permitted"
            }]
        });
        let p1 = json!({
            "pane_id": "w1:p1",
            "name": "web",
            "agent": "claude",
            "agent_status": "idle",
            "cwd": web_cwd.to_string_lossy(),
            "tab_id": "t1",
            "terminal_id": "term_p1",
            "state_change_seq": 1,
            "agent_session": {
                "agent": "claude",
                "source": "herdr:claude",
                "kind": "id",
                "value": "sess-web"
            },
            "tokens": { "name": "web", "short": "web" }
        });
        let p2 = json!({
            "pane_id": "w1:p2",
            "name": "db",
            "agent": "claude",
            "agent_status": "idle",
            "cwd": db_cwd.to_string_lossy(),
            "tab_id": "t2",
            "terminal_id": "term_p2",
            "state_change_seq": 1,
            "agent_session": {
                "agent": "claude",
                "source": "herdr:claude",
                "kind": "id",
                "value": "sess-db"
            },
            "tokens": { "name": "db", "short": "db" }
        });
        fs::write(
            mock_state.join("sessions.json"),
            serde_json::to_string(&sessions).unwrap(),
        )
        .unwrap();
        fs::write(
            mock_state.join("agents.json"),
            serde_json::to_string(&json!({ "result": { "agents": [p1, p2] } })).unwrap(),
        )
        .unwrap();
        fs::write(
            mock_state.join("agent_p1.json"),
            serde_json::to_string(&json!({ "result": { "agent": p1 } })).unwrap(),
        )
        .unwrap();
        fs::write(
            mock_state.join("agent_p2.json"),
            serde_json::to_string(&json!({ "result": { "agent": p2 } })).unwrap(),
        )
        .unwrap();
        fs::write(mock_state.join("screen.txt"), "claude> \n").unwrap();
        fs::write(
            mock_state.join("prompt_ok.json"),
            r#"{"result":{"ok":true,"agent_status":"working"}}"#,
        )
        .unwrap();

        #[cfg(unix)]
        let path_env = {
            use std::os::unix::fs::PermissionsExt;
            let script = mock_bin.join("herdr");
            fs::write(
                &script,
                "#!/bin/sh\n\
                 state=\"${MOCK_STATE:?}\"\n\
                 case \"$1\" in\n\
                   --version) printf 'herdr 0.9.5-mock\\n' ;;\n\
                   session) cat \"$state/sessions.json\" ;;\n\
                   agent)\n\
                     case \"$2\" in\n\
                       list) cat \"$state/agents.json\" ;;\n\
                       get)\n\
                         case \"$3\" in\n\
                           w1:p1|web) cat \"$state/agent_p1.json\" ;;\n\
                           w1:p2|db) cat \"$state/agent_p2.json\" ;;\n\
                           *) exit 1 ;;\n\
                         esac ;;\n\
                       read) cat \"$state/screen.txt\" ;;\n\
                       prompt) cat \"$state/prompt_ok.json\" ;;\n\
                       *) exit 1 ;;\n\
                     esac ;;\n\
                   *) exit 1 ;;\n\
                 esac\n",
            )
            .unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            format!("{}:/usr/bin:/bin", mock_bin.display())
        };
        #[cfg(windows)]
        let path_env = {
            let script = mock_bin.join("herdr.cmd");
            fs::write(
                &script,
                "@echo off\r\n\
                 if \"%~1\"==\"--version\" (\r\n\
                   echo herdr 0.9.5-mock\r\n\
                   exit /b 0\r\n\
                 )\r\n\
                 if \"%~1\"==\"session\" (\r\n\
                   type \"%MOCK_STATE%\\sessions.json\"\r\n\
                   exit /b 0\r\n\
                 )\r\n\
                 if \"%~1\"==\"agent\" (\r\n\
                   if \"%~2\"==\"list\" (\r\n\
                     type \"%MOCK_STATE%\\agents.json\"\r\n\
                     exit /b 0\r\n\
                   )\r\n\
                   if \"%~2\"==\"get\" (\r\n\
                     if \"%~3\"==\"w1:p1\" (\r\n\
                       type \"%MOCK_STATE%\\agent_p1.json\"\r\n\
                       exit /b 0\r\n\
                     )\r\n\
                     if \"%~3\"==\"web\" (\r\n\
                       type \"%MOCK_STATE%\\agent_p1.json\"\r\n\
                       exit /b 0\r\n\
                     )\r\n\
                     if \"%~3\"==\"w1:p2\" (\r\n\
                       type \"%MOCK_STATE%\\agent_p2.json\"\r\n\
                       exit /b 0\r\n\
                     )\r\n\
                     if \"%~3\"==\"db\" (\r\n\
                       type \"%MOCK_STATE%\\agent_p2.json\"\r\n\
                       exit /b 0\r\n\
                     )\r\n\
                     exit /b 1\r\n\
                   )\r\n\
                   if \"%~2\"==\"read\" (\r\n\
                     type \"%MOCK_STATE%\\screen.txt\"\r\n\
                     exit /b 0\r\n\
                   )\r\n\
                   if \"%~2\"==\"prompt\" (\r\n\
                     type \"%MOCK_STATE%\\prompt_ok.json\"\r\n\
                     exit /b 0\r\n\
                   )\r\n\
                 )\r\n\
                 exit /b 1\r\n",
            )
            .unwrap();
            mock_bin.to_string_lossy().into_owned()
        };

        (path_env, mock_state.to_string_lossy().into_owned())
    }

    #[cfg(windows)]
    fn build_isolated_windows_fake_repo(root: &Path) -> PathBuf {
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("mods").join("patmat")).unwrap();
        fs::write(
            root.join("SKILL.md"),
            "---\nname: pat-mat\ndescription: windows e2e test\n---\n",
        )
        .unwrap();
        fs::write(
            root.join("README_NOT_COPIED.md"),
            "repo-only file that must never be copied into skill directories\n",
        )
        .unwrap();
        let launcher = root.join("bin").join("patmat.cmd");
        fs::copy(repo_root().join("scripts/patmat.cmd"), &launcher).unwrap();
        fs::write(root.join("mods").join("patmat").join("main.js"), "// mod\n").unwrap();
        fs::write(
            root.join("mods").join("patmat").join("mod.json"),
            r#"{"id":"patmat","version":"0.1.0"}"#,
        )
        .unwrap();
        launcher
    }

    /// FIX-04 end-to-end Windows install-layer test via compiled `patmat-rs.exe`:
    /// - Hostless base install succeeds with `host_missing` warning, creates NO fake host config,
    ///   and `doctor --no-start --json` reports `host_unavailable` without waking daemon.
    /// - Symlink-free skill copy installs `SKILL.md` only (`EntryKind::CopiedFile`), preserves
    ///   pre-existing user skill and instruction files, and cleans up unmodified copies on uninstall.
    /// - Windows login startup item records `service:windows_login_item` in manifest, preserves
    ///   user-edited `.cmd` in `left_in_place` across upgrade & uninstall, and `--no-login-autostart`
    ///   removes an unmodified managed `.cmd`.
    #[cfg(windows)]
    #[test]
    fn windows_install_hostless_skill_copy_and_login_item_lifecycle() {
        let sb = IsolatedDaemonSandbox::new();
        let fake_repo = sb._tmp.path().join("fake-pat-mat");
        let launcher = build_isolated_windows_fake_repo(&fake_repo);

        // Isolated PATH with CLI stubs ONLY (NO `herdr`, NO `hc`).
        let cli_bin = sb._tmp.path().join("cli-stubs");
        fs::create_dir_all(&cli_bin).unwrap();
        for cli in ["claude", "codex", "agy", "grok"] {
            fs::write(
                cli_bin.join(format!("{cli}.cmd")),
                format!("@echo off\r\nif \"%~1\"==\"--version\" echo {cli} 1.0.0\r\nexit /b 0\r\n"),
            )
            .unwrap();
        }

        // Pre-seed user files that MUST NEVER be overwritten.
        let existing_grok_skill = sb
            .home
            .join(".grok")
            .join("skills")
            .join("pat-mat")
            .join("SKILL.md");
        fs::create_dir_all(existing_grok_skill.parent().unwrap()).unwrap();
        fs::write(&existing_grok_skill, "# user custom grok skill\n").unwrap();

        let existing_claude_md = sb.home.join(".claude").join("CLAUDE.md");
        fs::create_dir_all(existing_claude_md.parent().unwrap()).unwrap();
        fs::write(&existing_claude_md, "# user custom instructions\n").unwrap();

        let bin_path = patmat_bin();
        let bin_str = bin_path.to_string_lossy().into_owned();
        let shim_str = launcher.to_string_lossy().into_owned();
        let path_str = cli_bin.to_string_lossy().into_owned();
        let install_env = [
            ("PATMAT_SHIM_PATH", shim_str.as_str()),
            ("PATMAT_BIN", bin_str.as_str()),
            ("PATH", path_str.as_str()),
        ];

        // 1. Hostless base install succeeds on Windows with `host_missing` warning.
        let (ok_inst, inst_doc) = sb.run_json(&["install", "--json"], &install_env);
        assert!(ok_inst, "hostless Windows install failed: {inst_doc}");
        assert_eq!(inst_doc["ok"], true);
        let conflicts = inst_doc["data"]["plan"]["conflicts"].as_array().unwrap();
        assert!(
            conflicts
                .iter()
                .any(|c| c["kind"] == "host_missing" && c["severity"] == "warn"),
            "expected host_missing warn conflict on hostless Windows install: {inst_doc}"
        );
        assert!(
            inst_doc["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap_or("").contains("host_missing")),
            "expected host_missing in warnings: {inst_doc}"
        );
        assert!(
            !sb.home
                .join(".config")
                .join("herdr")
                .join("config.toml")
                .exists(),
            "hostless install must not create fake herdr config"
        );
        assert!(
            !sb.home.join(".config").join("herdr-app").exists(),
            "hostless install must not create fake herdr-app config"
        );

        // 2. Passive `doctor --no-start --json` explicitly reports missing host and never wakes daemon.
        let (ok_doc, doc_report) = sb.run_json(&["doctor", "--no-start", "--json"], &install_env);
        assert!(
            !ok_doc,
            "hostless doctor --no-start must fail on missing host: {doc_report}"
        );
        let hosts_chk = doc_report["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["layer"] == "install" && c["component"] == "hosts")
            .expect("doctor must include install/hosts check");
        assert_eq!(hosts_chk["status"], "fail");
        assert_eq!(hosts_chk["code"], "host_unavailable");
        assert!(
            !sb.socket_path.exists(),
            "doctor --no-start must remain zero-wake"
        );

        // 3. Symlink-free skill copy (`EntryKind::CopiedFile`), existing user files untouched.
        let claude_skill_dir = sb.home.join(".claude").join("skills").join("pat-mat");
        let shared_skill_dir = sb.home.join(".agents").join("skills").join("pat-mat");
        assert!(claude_skill_dir.join("SKILL.md").is_file());
        assert!(
            !fs::symlink_metadata(&claude_skill_dir)
                .unwrap()
                .file_type()
                .is_symlink(),
            "Windows skill install must copy SKILL.md without requiring symlinks"
        );
        assert!(!claude_skill_dir.join("README_NOT_COPIED.md").exists());
        assert!(shared_skill_dir.join("SKILL.md").is_file());
        assert_eq!(
            fs::read_to_string(&existing_grok_skill).unwrap(),
            "# user custom grok skill\n",
            "pre-existing user SKILL.md must remain untouched"
        );
        assert!(
            fs::read_to_string(&existing_claude_md)
                .unwrap()
                .contains("# user custom instructions")
        );

        let manifest_path = sb.state_dir.join("install-manifest.json");
        let manifest_v1: Value =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        let entries_v1 = manifest_v1["entries"].as_array().unwrap();
        for skill_id in ["skill:claude", "skill:codex", "skill:agy"] {
            let e = entries_v1
                .iter()
                .find(|e| e["id"] == skill_id)
                .unwrap_or_else(|| panic!("manifest missing {skill_id}: {manifest_v1}"));
            assert_eq!(e["kind"], "copied_file");
            assert!(e["content_sha256"].as_str().is_some_and(|s| !s.is_empty()));
        }
        let login_entry = entries_v1
            .iter()
            .find(|e| e["id"] == "service:windows_login_item")
            .expect("manifest must record service:windows_login_item");
        assert_eq!(login_entry["kind"], "service_unit");
        assert_eq!(login_entry["ownership"], "created");
        let orig_login_sha = login_entry["content_sha256"]
            .as_str()
            .expect("service:windows_login_item must record content_sha256")
            .to_string();

        // 4. Windows login item exists and passive daemon status observes Enabled without waking.
        let unit_path = sb.service_dir.join("patmat-daemon.cmd");
        assert!(unit_path.is_file());
        let (_, st_enabled) = sb.run_json(&["daemon", "status", "--json"], &[]);
        assert_eq!(st_enabled["data"]["running"], false);
        assert_eq!(st_enabled["data"]["login_item"]["state"], "enabled");
        assert_eq!(st_enabled["data"]["login_item"]["enabled"], true);

        // 5. User-edited `patmat-daemon.cmd` MUST be preserved in `left_in_place` across BOTH
        //    upgrade AND uninstall, keeping the original manifest digest!
        let edited_body = format!(
            "{}\r\nREM user custom tweak\r\n",
            fs::read_to_string(&unit_path).unwrap()
        );
        fs::write(&unit_path, &edited_body).unwrap();

        let (ok_upg, upg_doc) = sb.run_json(&["install", "--json"], &install_env);
        assert!(ok_upg, "upgrade with edited login item failed: {upg_doc}");
        assert_eq!(fs::read_to_string(&unit_path).unwrap(), edited_body);
        assert!(
            upg_doc["data"]["left_in_place"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["category"] == "service_login_item"),
            "upgrade must report user-edited login item in left_in_place: {upg_doc}"
        );
        let manifest_after_upg: Value =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        let login_after_upg = manifest_after_upg["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == "service:windows_login_item")
            .unwrap();
        assert_eq!(
            login_after_upg["content_sha256"].as_str(),
            Some(orig_login_sha.as_str()),
            "upgrade preserving user edits must keep original manifest digest"
        );

        let (ok_un_edit, un_edit_doc) = sb.run_json(&["uninstall", "--json"], &install_env);
        assert!(
            ok_un_edit,
            "uninstall with edited login item failed: {un_edit_doc}"
        );
        assert_eq!(fs::read_to_string(&unit_path).unwrap(), edited_body);
        assert!(
            un_edit_doc["data"]["left_in_place"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["category"] == "service_login_item"),
            "uninstall must report user-edited login item in left_in_place: {un_edit_doc}"
        );
        assert_eq!(
            fs::read_to_string(&existing_grok_skill).unwrap(),
            "# user custom grok skill\n"
        );
        assert!(
            !claude_skill_dir.exists() && !shared_skill_dir.exists(),
            "unmodified managed skill copies must be removed on uninstall"
        );

        // 6. Clean reinstall -> `--no-login-autostart` actively removes unmodified managed `.cmd`
        //    and removes `service:windows_login_item` from manifest.
        fs::remove_file(&unit_path).unwrap();
        let (ok_reinst, reinst_doc) = sb.run_json(&["install", "--json"], &install_env);
        assert!(ok_reinst, "clean reinstall failed: {reinst_doc}");
        assert!(unit_path.is_file());

        let (ok_dis, dis_doc) =
            sb.run_json(&["install", "--no-login-autostart", "--json"], &install_env);
        assert!(ok_dis, "install --no-login-autostart failed: {dis_doc}");
        assert!(
            !unit_path.exists(),
            "--no-login-autostart must actively remove unmodified managed patmat-daemon.cmd"
        );
        let manifest_after_dis: Value =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        assert!(
            !manifest_after_dis["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["id"] == "service:windows_login_item"),
            "manifest must clear service:windows_login_item after --no-login-autostart"
        );
        let (_, st_dis) = sb.run_json(&["daemon", "status", "--json"], &[]);
        assert_eq!(st_dis["data"]["login_item"]["enabled"], false);
    }

    /// FIX-14 end-to-end Windows install-layer test via real `patmat-rs.exe install --desktop`:
    /// preview (`--dry-run`) and real `install` MUST agree on `blocked_needs_isolation_proof`,
    /// skip OS pairing BEFORE touching daemon/credentials/DB, refuse `Proven` test overrides,
    /// and leave shared CLI config bytes 100% untouched.
    #[cfg(windows)]
    #[test]
    fn windows_install_desktop_shared_configs_block_before_pairing_and_agree_with_preview() {
        let sb = IsolatedDaemonSandbox::new();
        let fake_repo = sb._tmp.path().join("fake-pat-mat");
        let launcher = build_isolated_windows_fake_repo(&fake_repo);

        // Seed shared CLI configs for Antigravity and Codex.
        let agy_cfg = sb
            .home
            .join(".gemini")
            .join("antigravity")
            .join("mcp_config.json");
        fs::create_dir_all(agy_cfg.parent().unwrap()).unwrap();
        let orig_agy = "{\n  \"mcpServers\": {\n    \"github\": { \"command\": \"npx\", \"args\": [\"@mcp/github\"] }\n  }\n}\n";
        fs::write(&agy_cfg, orig_agy).unwrap();

        let codex_cfg = sb.home.join(".codex").join("config.toml");
        fs::create_dir_all(codex_cfg.parent().unwrap()).unwrap();
        let orig_codex =
            "# keep untouched\nmodel = \"o3\"\n\n[mcp_servers.docs]\ncommand = \"docs-mcp\"\n";
        fs::write(&codex_cfg, orig_codex).unwrap();

        // Seed fake desktop executables inside TempDir.
        let fake_apps = sb._tmp.path().join("fake-apps");
        fs::create_dir_all(&fake_apps).unwrap();
        let fake_agy_app = fake_apps.join("Antigravity.exe");
        let fake_codex_app = fake_apps.join("Codex.exe");
        fs::write(&fake_agy_app, b"MZ").unwrap();
        fs::write(&fake_codex_app, b"MZ").unwrap();

        // Attempt to bypass fail-closed blocking with `test_isolation_overrides.json` = Proven AND
        // `test_auth_policy.json` = approve; unsupported Windows MUST ignore the override and
        // skip OS pairing completely (daemon stays unwoken, zero credentials/DB created).
        fs::write(
            sb.state_dir.join("test_isolation_overrides.json"),
            serde_json::to_vec(&json!({
                "antigravity-desktop": { "state": "proven", "detail": "attempted override" },
                "codex-desktop": { "state": "proven", "detail": "attempted override" }
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            sb.state_dir.join("test_auth_policy.json"),
            serde_json::to_vec(&json!({ "mode": "approve" })).unwrap(),
        )
        .unwrap();

        let empty_path_dir = sb._tmp.path().join("empty-path");
        fs::create_dir_all(&empty_path_dir).unwrap();
        let bin_path = patmat_bin();
        let bin_str = bin_path.to_string_lossy().into_owned();
        let shim_str = launcher.to_string_lossy().into_owned();
        let path_str = empty_path_dir.to_string_lossy().into_owned();
        let install_env = [
            ("PATMAT_SHIM_PATH", shim_str.as_str()),
            ("PATMAT_BIN", bin_str.as_str()),
            ("PATH", path_str.as_str()),
        ];
        let agy_override = format!("antigravity-desktop={}", fake_agy_app.display());
        let codex_override = format!("codex-desktop={}", fake_codex_app.display());

        // 1. Dry-run preview (`patmat-rs install --dry-run --desktop ... --json`).
        let (ok_dry, dry_doc) = sb.run_json(
            &[
                "install",
                "--dry-run",
                "--desktop",
                "antigravity-desktop",
                "--desktop",
                "codex-desktop",
                "--desktop-app",
                &agy_override,
                "--desktop-app",
                &codex_override,
                "--desktop-scope",
                "full",
                "--json",
            ],
            &install_env,
        );
        assert!(ok_dry, "desktop install --dry-run failed: {dry_doc}");
        for cid in ["antigravity-desktop", "codex-desktop"] {
            let c = dry_doc["data"]["desktop_clients"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["client_id"] == cid)
                .unwrap_or_else(|| panic!("dry-run missing {cid}: {dry_doc}"));
            assert_eq!(c["selected"], true);
            assert_eq!(c["detected"], true);
            assert_eq!(c["status"], "blocked_needs_isolation_proof");
            assert_eq!(c["shared_cli_isolation_proven"], false);
            assert_eq!(c["credentials_written_to_config"], false);
            assert_eq!(c["pairing_state"], "not_paired");
        }
        assert!(!sb.state_dir.join("install-manifest.json").exists());
        assert!(!sb.socket_path.exists());

        // 2. Real install (`patmat-rs install --desktop ... --desktop-scope full --json`).
        let (ok_real, real_doc) = sb.run_json(
            &[
                "install",
                "--desktop",
                "antigravity-desktop",
                "--desktop",
                "codex-desktop",
                "--desktop-app",
                &agy_override,
                "--desktop-app",
                &codex_override,
                "--desktop-scope",
                "full",
                "--json",
            ],
            &install_env,
        );
        assert!(ok_real, "real Windows desktop install failed: {real_doc}");
        for cid in ["antigravity-desktop", "codex-desktop"] {
            let c = real_doc["data"]["plan"]["desktop_clients"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["client_id"] == cid)
                .unwrap_or_else(|| panic!("real install missing {cid}: {real_doc}"));
            assert_eq!(
                c["status"], "blocked_needs_isolation_proof",
                "preview and real install must agree on BlockedNeedsIsolationProof for {cid}: {real_doc}"
            );
            assert_eq!(c["shared_cli_isolation_proven"], false);
            assert_eq!(c["credentials_written_to_config"], false);
            assert_eq!(
                c["pairing_state"], "not_paired",
                "OS pairing must be skipped before auth on unsupported Windows for {cid}"
            );
            assert!(
                real_doc["warnings"].as_array().unwrap().iter().any(|w| {
                    let s = w.as_str().unwrap_or("");
                    s.contains(cid) && s.contains("pairing skipped")
                }),
                "expected pre-pairing skip warning for {cid}: {real_doc}"
            );
        }

        // Verify zero shared-config mutation, zero daemon wake, zero credentials, zero desktop manifest entries.
        assert_eq!(fs::read_to_string(&agy_cfg).unwrap(), orig_agy);
        assert_eq!(fs::read_to_string(&codex_cfg).unwrap(), orig_codex);
        assert!(
            !sb.socket_path.exists(),
            "pre-pairing skip must NOT wake daemon"
        );
        assert!(
            !sb.state_dir.join("credentials").exists(),
            "pre-pairing skip must create zero management credentials"
        );
        assert!(
            !sb.state_dir.join("state.sqlite3").exists(),
            "pre-pairing skip must create zero management DB pairings"
        );
        let manifest: Value = serde_json::from_str(
            &fs::read_to_string(sb.state_dir.join("install-manifest.json")).unwrap(),
        )
        .unwrap();
        let entries = manifest["entries"].as_array().unwrap();
        assert!(
            !entries
                .iter()
                .any(|e| e["id"] == "desktop:antigravity-desktop"
                    || e["id"] == "desktop:codex-desktop"),
            "blocked shared desktop clients must not record desktop manifest entries: {manifest}"
        );
    }

    /// FIX-17.4 & FIX-17.5 native Windows relay classification test:
    /// - Genuine direct-IPC restriction (`PATMAT_TEST_RESTRICT_DIRECT_IPC=1`) allows host-permitted
    ///   private file-relay for ordinary clients (`presets`, `who`) while refusing management (`manage who`).
    /// - Integrity attacks (NTFS junction runtime dir named `"Permission denied"`, unprotected/broad-DACL
    ///   runtime dir) NEVER fall back to relay.
    /// - Corrupt/tampered `relay/relay.json` (malformed JSON, wrong `mac_key_hex`, or broad DACL)
    ///   all fail closed with `auth_denied`.
    #[cfg(windows)]
    #[test]
    fn windows_relay_fallback_restriction_vs_integrity_and_corrupt_credentials() {
        use patmat::sys_windows::{apply_owner_only_dacl, verify_owner_only_path};

        let sb = IsolatedDaemonSandbox::new();
        let (mock_path, mock_state) = install_cross_platform_mock_herdr(&sb);

        fs::write(
            sb.config_dir.join("config.toml"),
            "[relay]\nenabled = true\nallowed_hosts = [\"herdr\"]\n",
        )
        .unwrap();

        let daemon_env = [
            ("PATH", mock_path.as_str()),
            ("MOCK_STATE", mock_state.as_str()),
        ];
        let (ok_start, start_doc) = sb.run_json(&["daemon", "start", "--json"], &daemon_env);
        assert!(
            ok_start,
            "daemon start with relay enabled failed: {start_doc}"
        );

        let relay_desc = sb.state_dir.join("relay").join("relay.json");
        assert!(relay_desc.is_file(), "expected relay/relay.json to exist");
        verify_owner_only_path(&relay_desc, "relay")
            .expect("relay/relay.json must have verified owner-only DACL");

        // 1. Direct-IPC restriction: ordinary `presets` & `who` succeed over private file-relay;
        //    management `manage who` fails closed with `auth_denied`.
        let restricted_herdr_env = [
            ("PATH", mock_path.as_str()),
            ("MOCK_STATE", mock_state.as_str()),
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1"),
        ];
        let (ok_presets, presets_doc) = sb.run_json(&["presets", "--json"], &restricted_herdr_env);
        assert!(
            ok_presets,
            "ordinary presets under direct-IPC restriction must succeed via relay: {presets_doc}"
        );
        let (ok_who, who_doc) = sb.run_json(&["who", "--json"], &restricted_herdr_env);
        assert!(
            ok_who,
            "ordinary who under direct-IPC restriction must succeed via relay: {who_doc}"
        );

        let (ok_mgmt, mgmt_doc) = sb.run_json(
            &["manage", "who", "--json"],
            &[("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1")],
        );
        assert!(
            !ok_mgmt,
            "management command must refuse private file-relay: {mgmt_doc}"
        );
        assert_eq!(mgmt_doc["error"]["code"], "auth_denied");

        // 2. Integrity attack: NTFS junction runtime dir inside folder named "Permission denied"
        //    MUST fail closed and NEVER fall back to relay!
        let decoy_parent = sb._tmp.path().join("Permission denied");
        fs::create_dir_all(&decoy_parent).unwrap();
        let junction_rt = decoy_parent.join("run");
        let mklink = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junction_rt.to_str().unwrap(),
                sb.runtime_dir.to_str().unwrap(),
            ])
            .output()
            .expect("spawn cmd mklink /J");
        assert!(mklink.status.success(), "mklink /J failed");
        let junction_sock = junction_rt.join("patmatd.sock");
        let junction_sock_str = junction_sock.to_string_lossy().into_owned();
        let (ok_junc, junc_doc) = sb.run_json(
            &["presets", "--json"],
            &[
                ("PATH", mock_path.as_str()),
                ("MOCK_STATE", mock_state.as_str()),
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p1"),
                ("PATMAT_SOCKET", junction_sock_str.as_str()),
            ],
        );
        let _ = fs::remove_dir(&junction_rt);
        assert!(
            !ok_junc,
            "junction runtime_dir must NEVER fall back to relay: {junc_doc}"
        );
        let junc_code = junc_doc["error"]["code"].as_str().unwrap_or("");
        assert!(
            junc_code == "auth_denied" || junc_code == "daemon_unavailable",
            "expected integrity rejection for junction runtime_dir, got: {junc_doc}"
        );

        // 3. Integrity attack: unprotected / Everyone-readable runtime dir MUST fail closed
        //    (`auth_denied`) and NEVER fall back to relay!
        let open_rt = sb._tmp.path().join("open-dacl-rt");
        fs::create_dir_all(&open_rt).unwrap();
        let _ = Command::new("icacls")
            .args([open_rt.to_str().unwrap(), "/grant", "*S-1-1-0:R"])
            .output();
        let open_sock = open_rt.join("patmatd.sock");
        let open_sock_str = open_sock.to_string_lossy().into_owned();
        let (ok_open, open_doc) = sb.run_json(
            &["presets", "--json"],
            &[
                ("PATH", mock_path.as_str()),
                ("MOCK_STATE", mock_state.as_str()),
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p1"),
                ("PATMAT_SOCKET", open_sock_str.as_str()),
            ],
        );
        assert!(
            !ok_open,
            "unsafe DACL runtime_dir must NEVER fall back to relay: {open_doc}"
        );
        assert_eq!(open_doc["error"]["code"], "auth_denied");

        // 4. Corrupt / tampered relay credentials fail closed (`auth_denied`):
        let orig_relay_bytes = fs::read(&relay_desc).unwrap();

        // 4a. Malformed JSON relay descriptor.
        fs::write(&relay_desc, b"{not-valid-json").unwrap();
        apply_owner_only_dacl(&relay_desc).unwrap();
        let (ok_bad_json, bad_json_doc) =
            sb.run_json(&["presets", "--json"], &restricted_herdr_env);
        assert!(!ok_bad_json);
        assert_eq!(bad_json_doc["error"]["code"], "auth_denied");

        // 4b. Tampered `mac_key_hex` (valid 64-hex but wrong key -> constant-time HMAC mismatch).
        let mut tampered_desc: Value = serde_json::from_slice(&orig_relay_bytes).unwrap();
        let orig_key = tampered_desc["mac_key_hex"].as_str().unwrap().to_string();
        let flipped_last = if orig_key.ends_with('0') { '1' } else { '0' };
        let mut bad_key = orig_key[..orig_key.len() - 1].to_string();
        bad_key.push(flipped_last);
        tampered_desc["mac_key_hex"] = Value::String(bad_key);
        fs::write(&relay_desc, serde_json::to_vec(&tampered_desc).unwrap()).unwrap();
        apply_owner_only_dacl(&relay_desc).unwrap();
        let (ok_bad_mac, bad_mac_doc) = sb.run_json(&["presets", "--json"], &restricted_herdr_env);
        assert!(
            !ok_bad_mac,
            "tampered relay mac_key_hex must fail closed: {bad_mac_doc}"
        );
        assert_eq!(bad_mac_doc["error"]["code"], "auth_denied");

        // 4c. Broadened DACL on valid `relay/relay.json` fails closed (`auth_denied`).
        fs::write(&relay_desc, &orig_relay_bytes).unwrap();
        apply_owner_only_dacl(&relay_desc).unwrap();
        let icacls_relay = Command::new("icacls")
            .args([relay_desc.to_str().unwrap(), "/grant", "*S-1-1-0:R"])
            .output();
        if icacls_relay.is_ok_and(|out| out.status.success()) {
            let (ok_wide, wide_doc) = sb.run_json(&["presets", "--json"], &restricted_herdr_env);
            assert!(
                !ok_wide,
                "Everyone-readable relay.json must fail closed: {wide_doc}"
            );
            assert_eq!(wide_doc["error"]["code"], "auth_denied");
        }

        // 4d. Restoring strict owner-only DACL on valid `relay.json` restores relay operation.
        apply_owner_only_dacl(&relay_desc).unwrap();
        let (ok_restored, restored_doc) =
            sb.run_json(&["presets", "--json"], &restricted_herdr_env);
        assert!(
            ok_restored,
            "restored owner-only relay.json must work again: {restored_doc}"
        );
    }

    fn parse_http_response(raw: &[u8]) -> (u16, String, Value) {
        let text = String::from_utf8_lossy(raw).into_owned();
        let (head, body) = text
            .split_once("\r\n\r\n")
            .map_or((text.as_str(), ""), |(h, b)| (h, b));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let parsed = serde_json::from_str(body).unwrap_or(Value::Null);
        (status, text, parsed)
    }

    fn build_http_rpc_req(addr: &str, token: &str, body: &str) -> String {
        format!(
            "POST /rpc HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn http_rpc_post(addr: &str, token: &str, body: &str) -> (u16, String, Value) {
        use std::io::{Read, Write};
        use std::net::TcpStream;

        let req = build_http_rpc_req(addr, token, body);
        let mut stream = TcpStream::connect(addr).expect("connect loopback HTTP");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        parse_http_response(&raw)
    }

    /// FIX-16 cross-platform (macOS + native Windows) loopback HTTP integration test:
    /// 1. Slowloris header trickle is rejected with HTTP 408 near `HTTP_REQUEST_READ_DEADLINE` (5s).
    /// 2. Saturating all 16 loopback HTTP slots causes the 17th HTTP request to return 503 `busy`,
    ///    while direct local IPC (`daemon status`, `presets`) still succeeds cleanly, and dropping
    ///    the 16 held sockets releases permits so HTTP recovers to 200 OK.
    /// 3. Disconnecting a loopback HTTP `get_result(wait_seconds=30)` client releases `active_waiters`
    ///    promptly via `PeerDisconnectProbe::TcpStream`.
    #[test]
    fn loopback_http_16_cap_slowloris_deadline_and_tcp_disconnect_release() {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::sync::atomic::{AtomicBool, Ordering};

        let sb = IsolatedDaemonSandbox::new();
        let (mock_path, mock_state) = install_cross_platform_mock_herdr(&sb);
        fs::write(
            sb.config_dir.join("config.toml"),
            "[network]\nenabled = true\nlisten = \"127.0.0.1:0\"\n",
        )
        .unwrap();

        let daemon_env = [
            ("PATH", mock_path.as_str()),
            ("MOCK_STATE", mock_state.as_str()),
        ];
        let (ok_start, start_doc) = sb.run_json(&["daemon", "start", "--json"], &daemon_env);
        assert!(
            ok_start,
            "daemon start with loopback HTTP failed: {start_doc}"
        );

        let addr = fs::read_to_string(sb.runtime_dir.join("loopback.addr"))
            .unwrap()
            .trim()
            .to_string();
        let token = fs::read_to_string(sb.runtime_dir.join("loopback.token"))
            .unwrap()
            .trim()
            .to_string();

        let presets_body = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "presets",
            "params": {
                "caller": null,
                "scope": "all",
                "validate": false
            }
        }))
        .unwrap();

        // 1. Baseline HTTP 200 works cleanly.
        let (st_ok, raw_ok, _) = http_rpc_post(&addr, &token, &presets_body);
        assert_eq!(
            st_ok, 200,
            "baseline loopback HTTP presets failed: {raw_ok}"
        );

        // 2. Slowloris header trickle hits absolute read deadline (HTTP 408) in < 9s.
        let addr_slow = addr.clone();
        let slow_handle = thread::spawn(move || {
            let mut writer = TcpStream::connect(&addr_slow).unwrap();
            let mut reader = writer.try_clone().unwrap();
            reader
                .set_read_timeout(Some(Duration::from_secs(12)))
                .unwrap();
            let done = Arc::new(AtomicBool::new(false));
            let done_r = Arc::clone(&done);
            let t0 = Instant::now();
            let r_t = thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = reader.read_to_end(&mut buf);
                done_r.store(true, Ordering::SeqCst);
                (buf, t0.elapsed())
            });
            let trickle = format!(
                "POST /rpc HTTP/1.1\r\nHost: {addr_slow}\r\nX-Slow: {}",
                "a".repeat(64)
            );
            for &b in trickle.as_bytes() {
                if done.load(Ordering::SeqCst) || writer.write_all(&[b]).is_err() {
                    break;
                }
                let _ = writer.flush();
                thread::sleep(Duration::from_millis(350));
            }
            let (raw, elapsed) = r_t.join().unwrap();
            (parse_http_response(&raw), elapsed)
        });
        let ((st_slow, raw_slow, _), slow_elapsed) = slow_handle.join().unwrap();
        assert_eq!(
            st_slow, 408,
            "slowloris headers must be rejected with HTTP 408, got: {raw_slow}"
        );
        assert!(
            slow_elapsed < Duration::from_secs(9),
            "slowloris headers must terminate near 5s deadline, took {slow_elapsed:?}"
        );

        // 3. Saturate all 16 loopback HTTP slots -> 17th returns 503 busy while direct IPC succeeds.
        let partial_head = format!("POST /rpc HTTP/1.1\r\nHost: {addr}\r\n");
        let mut held_streams = Vec::with_capacity(16);
        for _ in 0..16 {
            let mut s = TcpStream::connect(&addr).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(partial_head.as_bytes()).unwrap();
            s.flush().unwrap();
            held_streams.push(s);
        }
        // Poll briefly until the accept loop has admitted all 16 partial-header connections and
        // rejects a 17th with HTTP 503 `busy`.
        let cap_deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_503 = false;
        let mut last_17 = (0u16, String::new(), Value::Null);
        while Instant::now() < cap_deadline {
            last_17 = http_rpc_post(&addr, &token, &presets_body);
            if last_17.0 == 503 {
                saw_503 = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            saw_503,
            "17th HTTP connection beyond cap 16 must return 503 busy, got: {} {}",
            last_17.0, last_17.1
        );
        assert_eq!(last_17.2["error"]["data"]["code"], "busy");

        // While all 16 HTTP slots are saturated, direct local IPC MUST still succeed cleanly.
        let (ok_ipc_st, ipc_st_doc) = sb.run_json(&["daemon", "status", "--json"], &[]);
        assert!(
            ok_ipc_st,
            "direct IPC status must succeed while HTTP is saturated: {ipc_st_doc}"
        );
        let (ok_ipc_pr, ipc_pr_doc) = sb.run_json(&["presets", "--json"], &[]);
        assert!(
            ok_ipc_pr,
            "direct IPC presets must succeed while HTTP is saturated: {ipc_pr_doc}"
        );

        // Drop all 16 held streams -> HTTP permits release and 200 OK recovers cleanly.
        drop(held_streams);
        let mut recovered = false;
        let rec_deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < rec_deadline {
            let (st, _, _) = http_rpc_post(&addr, &token, &presets_body);
            if st == 200 {
                recovered = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            recovered,
            "HTTP must recover to 200 OK after saturated connections close"
        );

        // 4. Real `PeerDisconnectProbe::TcpStream` waiter release on client TCP close.
        let p1_env = [
            ("PATH", mock_path.as_str()),
            ("MOCK_STATE", mock_state.as_str()),
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
        ];
        let (ok_ask, ask_doc) = sb.run_json_with_stdin(
            &["ask", "db", "-s", "Fix16TcpWait", "--json"],
            &p1_env,
            Some("Hold waiter until HTTP TCP disconnect"),
        );
        assert!(ok_ask, "ask db failed: {ask_doc}");
        let ask_id = ask_doc["data"]["id"].as_str().unwrap().to_string();

        let wait_body = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "get_result",
            "params": {
                "operation_id": null,
                "caller": {
                    "host": "herdr",
                    "pane_id": "w1:p1",
                    "socket_path": null,
                    "hc_terminal_socket": null,
                    "hc_scope": null,
                    "thread_id": null,
                    "cwd": null,
                    "pid": null
                },
                "args": {
                    "id": ask_id,
                    "wait_seconds": 30
                }
            }
        }))
        .unwrap();
        let wait_req = build_http_rpc_req(&addr, &token, &wait_body);
        let mut wait_stream = TcpStream::connect(&addr).unwrap();
        wait_stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        wait_stream.write_all(wait_req.as_bytes()).unwrap();
        wait_stream.flush().unwrap();

        let wait_for_waiters = |expected: u64, timeout: Duration| -> bool {
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                let (ok, st) = sb.run_json(&["daemon", "status", "--json"], &[]);
                if ok && st["data"]["active_waiters"].as_u64() == Some(expected) {
                    return true;
                }
                thread::sleep(Duration::from_millis(30));
            }
            false
        };
        assert!(
            wait_for_waiters(1, Duration::from_secs(5)),
            "loopback HTTP get_result(wait_seconds=30) must register active_waiters == 1"
        );

        drop(wait_stream);
        assert!(
            wait_for_waiters(0, Duration::from_secs(5)),
            "closing loopback HTTP client socket must release active_waiters via PeerDisconnectProbe::TcpStream"
        );
    }
}
