//! Explicit management CLI (`patmat manage ...`), per-desktop credential storage, macOS
//! `LocalAuthentication` (Q21) and `Security.framework` origin verification (Q22), and desktop
//! management MCP client helpers (Q23).

#[cfg(feature = "test-support")]
use std::collections::HashMap;
#[cfg(target_os = "macos")]
use std::collections::HashSet;
#[cfg(unix)]
use std::ffi::CStr;
#[cfg(target_os = "macos")]
use std::ffi::CString;
#[cfg(not(unix))]
use std::fs;
#[cfg(unix)]
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

#[cfg(any(target_os = "macos", feature = "test-support"))]
use patmat::desktop::SigningPolicy;
#[cfg(all(test, target_os = "macos"))]
use patmat::desktop::evaluate_origin_with_invariants;
use patmat::desktop::{
    DesktopPairingSnapshot, DesktopPlanContext, ExpectedIdentity, InspectedBundle,
    IsolationProofResult, OriginRequirementRecord, TrustedPatmatIdentity, VerifiedChain,
    build_desktop_plan, evaluate_origin_detailed, format_desktop_plan_text,
    is_forbidden_origin_basename, profile_for_client, validate_registration_plan,
    verify_stored_origin_record,
};
#[cfg(target_os = "macos")]
use patmat::desktop::{
    PeerArgvContext, ProcessArgvRole, VerifiedCodeSignature, VerifiedProcessNode,
    classify_process_argv_with_context, is_valid_cdhash_hex, path_within_bundle,
};
use patmat_core::address::{desktop_display_name, parse_management_target};
use patmat_core::answer::normalize_structured_choice;
use patmat_core::config::{PatmatConfig, PresetScope, parse_config_toml};
use patmat_core::envelope::{normalize_body, sanitize_single_line};
use patmat_core::error::{ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::ids::{IdKind, format_id, hex, is_id, validate_opaque_id};
use patmat_core::presets::resolve_and_validate_presets;
use patmat_core::projection::{
    PEEK_MAX_LINES, PEEK_MIN_LINES, format_elapsed_compact, validate_peek_lines,
};
use patmat_core::queue::ResolveDeliveryAction;
use patmat_proto::{
    AnswerDialogArgs, AnswerDialogParams, AnswerDialogResult, AskAgentParams, AskArgs, AskResult,
    CancelTaskArgs, CancelTaskResult, ClientKind, CloseAgentArgs, CloseAgentParams,
    CloseAgentResult, DEFAULT_STOP_TIMEOUT_SECONDS, GetResultArgs, GetResultResult,
    InterruptAgentArgs, InterruptAgentParams, InterruptAgentResult, ListAgentsParams,
    ListAgentsResult, ListTasksArgs, ListTasksParams, ListTasksResult, MAX_STOP_TIMEOUT_SECONDS,
    MAX_WAIT_SECONDS, ManageAuthorizeParams, ManageAuthorizeResult, ManageCancelTaskParams,
    ManageCliOperation, ManageConnectionsParams, ManageConnectionsResult, ManageGetResultParams,
    ManagePairArgs, ManagePairParams, ManagePairResult, ManageResolveDeliveryParams,
    ManageRevokeArgs, ManageRevokeParams, ManageRevokeResult, ManageUpgradeArgs,
    ManageUpgradeParams, ManageUpgradeResult, ManagementAuth, ManagementScope, PeekAgentArgs,
    PeekAgentParams, PeekAgentResult, RenameAgentArgs, RenameAgentParams, RenameAgentResult,
    ResolveDeliveryArgs, ResolveDeliveryResult, SendMessageArgs, SendMessageParams,
    SessionDiscoveryStatus, StartAgentArgs, StartAgentParams, StartAgentResult, capability,
};
#[cfg(feature = "test-support")]
use serde::Deserialize;
#[cfg(feature = "test-support")]
use serde_json::Value;
use serde_json::json;

use crate::cli::{
    ResultOutputMode, durable_ask_lookup_args, emit_cli_get_result,
    enrich_wait_error_for_known_ask, want_json_flag,
};
use crate::client::{CancelToken, CancellableCall, DaemonClient};
use crate::paths::{RuntimePaths, ensure_private_dir, read_config_file};
use crate::sys::random_16;

/// Local user authentication timeout in seconds (rulings Q21).
pub const AUTH_TIMEOUT_SECS: u32 = 60;

const AUTH_IPC_TIMEOUT: Duration = Duration::from_secs(70);
const MANAGE_WHO_IPC_TIMEOUT: Duration = Duration::from_secs(20);
const MANAGE_PEEK_IPC_TIMEOUT: Duration = Duration::from_secs(20);
const MANAGE_ANSWER_IPC_TIMEOUT: Duration = Duration::from_secs(30);
const MANAGE_INTERRUPT_IPC_HEADROOM_SECS: u64 = 15;
const MANAGE_ASK_IPC_TIMEOUT: Duration = Duration::from_secs(50);
const MANAGE_START_IPC_TIMEOUT: Duration = Duration::from_secs(90);
const MANAGE_RENAME_IPC_TIMEOUT: Duration = Duration::from_secs(30);
const MANAGE_CLOSE_IPC_TIMEOUT: Duration = Duration::from_secs(60);
const MANAGE_ADMIN_IPC_TIMEOUT: Duration = Duration::from_secs(20);
const RESULT_IPC_HEADROOM_SECS: u64 = 5;
const DESKTOP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const DESKTOP_KEEPALIVE_RPC_TIMEOUT: Duration = Duration::from_secs(5);

static MANAGE_SIGINT: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_manage_sigint(_sig: libc::c_int) {
    MANAGE_SIGINT.store(true, Ordering::SeqCst);
}

fn install_manage_wait_sigint() {
    MANAGE_SIGINT.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_manage_sigint as *const () as usize;
        libc::sigemptyset(&raw mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &raw const sa, std::ptr::null_mut());
    }
    #[cfg(windows)]
    patmat::sys_windows::install_ctrl_c_handler(&MANAGE_SIGINT);
}

#[cfg(unix)]
type FileObjectIdentity = (u64, u64);

#[cfg(windows)]
type FileObjectIdentity = patmat_core::windows_file_identity::WindowsFileIdentity;

#[cfg(not(any(unix, windows)))]
type FileObjectIdentity = (u64, u64);

#[cfg(not(windows))]
fn file_identity(meta: &fs::Metadata) -> FileObjectIdentity {
    #[cfg(unix)]
    {
        (meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos() as u64);
        (meta.len(), mtime)
    }
}

fn manage_interrupted() -> bool {
    MANAGE_SIGINT.load(Ordering::SeqCst)
}

#[cfg(target_os = "macos")]
const SEC_CODE_SIGNATURE_ADHOC: u32 = 0x0002;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn patmat_la_authenticate(
        reason_utf8: *const libc::c_char,
        timeout_secs: u32,
        err_buf: *mut libc::c_char,
        err_cap: usize,
    ) -> i32;

    #[allow(clippy::too_many_arguments)]
    fn patmat_sec_inspect_app_bundle(
        app_path_utf8: *const libc::c_char,
        expected_policy_req_utf8: *const libc::c_char,
        req_out: *mut libc::c_char,
        req_cap: usize,
        bundle_id_out: *mut libc::c_char,
        bundle_cap: usize,
        signing_id_out: *mut libc::c_char,
        signing_cap: usize,
        team_id_out: *mut libc::c_char,
        team_cap: usize,
        cdhash_out: *mut libc::c_char,
        cdhash_cap: usize,
        flags_out: *mut u32,
        err_buf: *mut libc::c_char,
        err_cap: usize,
    ) -> i32;

    #[allow(clippy::too_many_arguments)]
    fn patmat_sec_inspect_pid(
        pid: i32,
        paired_req_utf8: *const libc::c_char,
        valid_out: *mut i32,
        matches_req_out: *mut i32,
        apple_dev_id_out: *mut i32,
        bundle_id_out: *mut libc::c_char,
        bundle_cap: usize,
        signing_id_out: *mut libc::c_char,
        signing_cap: usize,
        team_id_out: *mut libc::c_char,
        team_cap: usize,
        cdhash_out: *mut libc::c_char,
        cdhash_cap: usize,
        flags_out: *mut u32,
        err_buf: *mut libc::c_char,
        err_cap: usize,
    ) -> i32;

    #[allow(clippy::too_many_arguments)]
    fn patmat_sec_verify_static_bundle(
        bundle_path_utf8: *const libc::c_char,
        bundle_id_out: *mut libc::c_char,
        bundle_cap: usize,
        signing_id_out: *mut libc::c_char,
        signing_cap: usize,
        team_id_out: *mut libc::c_char,
        team_cap: usize,
        cdhash_out: *mut libc::c_char,
        cdhash_cap: usize,
        flags_out: *mut u32,
        err_buf: *mut libc::c_char,
        err_cap: usize,
    ) -> i32;

    #[allow(clippy::too_many_arguments)]
    fn patmat_sec_verify_static_executable(
        exe_path_utf8: *const libc::c_char,
        bundle_id_out: *mut libc::c_char,
        bundle_cap: usize,
        signing_id_out: *mut libc::c_char,
        signing_cap: usize,
        team_id_out: *mut libc::c_char,
        team_cap: usize,
        cdhash_out: *mut libc::c_char,
        cdhash_cap: usize,
        flags_out: *mut u32,
        err_buf: *mut libc::c_char,
        err_cap: usize,
    ) -> i32;

    #[allow(clippy::too_many_arguments)]
    fn patmat_sec_inspect_live_code(
        pid: i32,
        canonical_exe_utf8: *const libc::c_char,
        expected_cdhash_utf8: *const libc::c_char,
        cdhash_out: *mut libc::c_char,
        cdhash_cap: usize,
        signing_id_out: *mut libc::c_char,
        signing_cap: usize,
        team_id_out: *mut libc::c_char,
        team_cap: usize,
        flags_out: *mut u32,
        err_buf: *mut libc::c_char,
        err_cap: usize,
    ) -> i32;

    fn patmat_proc_read_argv(
        pid: i32,
        out_buf: *mut libc::c_char,
        out_cap: usize,
        out_len: *mut usize,
        out_argc: *mut u32,
    ) -> i32;
}

/// Generate a 32-byte (256-bit) cryptographically random desktop credential as 64 lowercase hex
/// characters (rulings Q22).
pub fn generate_desktop_credential() -> Result<String, PatmatError> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("OS CSPRNG failed while generating management credential: {e}"),
        )
        .with_stage("auth")
    })?;
    Ok(hex(&raw))
}

/// Validate that a credential string is exactly 64 lowercase ASCII hex characters.
pub fn is_valid_credential_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Private path `~/.local/state/patmat/credentials/<client-id>.token` (rulings Q6, Q22).
pub fn credential_file_path(paths: &RuntimePaths, client_id: &str) -> PathBuf {
    paths.credentials_dir.join(format!("{client_id}.token"))
}

/// Private backup path `~/.local/state/patmat/credentials/.<client-id>.prev` held strictly during
/// coordinated pair/revoke transactions for rollback & crash recovery (F7).
pub fn credential_backup_path(paths: &RuntimePaths, client_id: &str) -> PathBuf {
    paths.credentials_dir.join(format!(".{client_id}.prev"))
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(feature = "test-support")]
#[derive(Clone, Debug, Deserialize)]
struct TestPairFault {
    fail_stage: String,
}

#[cfg(feature = "test-support")]
fn take_test_pair_fault(paths: &RuntimePaths) -> Option<String> {
    if !paths.test_mode {
        return None;
    }
    let fault_path = paths.state_dir.join("test_pair_fault.json");
    let raw = fs::read_to_string(&fault_path).ok()?;
    let _ = fs::remove_file(&fault_path);
    serde_json::from_str::<TestPairFault>(&raw)
        .ok()
        .map(|f| f.fail_stage)
}

fn write_private_synced_temp(
    dir: &Path,
    prefix: &str,
    payload: &[u8],
) -> Result<PathBuf, PatmatError> {
    let tmp_name = format!(".{prefix}.{}.tmp", hex(&random_16()));
    let tmp_path = dir.join(tmp_name);
    #[cfg(unix)]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "failed to create private credential file {}: {e}",
                    tmp_path.display()
                ),
            )
            .with_stage("auth")
        })?;
    #[cfg(windows)]
    let mut file =
        patmat::sys_windows::open_private_file_windows(&tmp_path, false, true, false, true, false)
            .map_err(|e| {
                PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!(
                        "failed to create private credential file {}: {e}",
                        tmp_path.display()
                    ),
                )
                .with_stage("auth")
            })?;
    if let Err(e) = file.write_all(payload).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PatmatError::new(
            ErrorCode::StoreFailure,
            format!(
                "failed to write private credential file {}: {e}",
                tmp_path.display()
            ),
        )
        .with_stage("auth"));
    }
    drop(file);
    #[cfg(unix)]
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        PatmatError::new(
            ErrorCode::StoreFailure,
            format!(
                "failed to set 0600 permissions on {}: {e}",
                tmp_path.display()
            ),
        )
        .with_stage("auth")
    })?;
    Ok(tmp_path)
}

/// Phase-1 prepared credential file ready for atomic publication coordinated with SQLite (F7).
///
/// - On [`PreparedCredentialFile::prepare`]: validates directory/target/backup safety, writes &
///   fsyncs the new credential into a private `0600` temp file (`O_CREAT | O_EXCL | O_NOFOLLOW`),
///   and snapshots any existing credential into a private `0600` `.prev` backup in the same dir.
/// - On [`PreparedCredentialFile::publish`]: atomically renames the staged file into place.
/// - On [`PreparedCredentialFile::restore_previous`]: atomically restores the `.prev` backup (or
///   removes the newly published file when no prior credential existed) if SQLite commit fails.
/// - On [`PreparedCredentialFile::finish_committed`]: removes `.prev` after SQLite commits.
/// - On `Drop`: removes unpublished temp/backup files so aborted attempts leave zero leftovers.
pub struct PreparedCredentialFile {
    target: PathBuf,
    tmp_path: PathBuf,
    backup_path: PathBuf,
    credentials_dir: PathBuf,
    had_previous: bool,
    published: bool,
    committed: bool,
    #[cfg(feature = "test-support")]
    fault_stage: Option<String>,
}

impl PreparedCredentialFile {
    pub fn prepare(
        paths: &RuntimePaths,
        client_id: &str,
        token_hex: &str,
    ) -> Result<Self, PatmatError> {
        if !is_valid_credential_hex(token_hex) {
            return Err(PatmatError::new(
                ErrorCode::InternalError,
                "invalid generated credential format",
            )
            .with_stage("auth"));
        }
        ensure_private_dir(&paths.credentials_dir, paths.uid)?;
        let target = credential_file_path(paths, client_id);
        let backup_path = credential_backup_path(paths, client_id);

        #[cfg(feature = "test-support")]
        let fault_stage = take_test_pair_fault(paths);

        let had_previous = match fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "refusing symlinked or non-regular credential file {}",
                            target.display()
                        ),
                    )
                    .with_stage("auth"));
                }
                #[cfg(unix)]
                if meta.uid() != paths.uid {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "credential file {} is owned by another user",
                            target.display()
                        ),
                    )
                    .with_stage("auth"));
                }
                #[cfg(windows)]
                patmat::sys_windows::verify_owner_only_path(&target, "auth")?;
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                return Err(PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!("cannot inspect credential file {}: {e}", target.display()),
                )
                .with_stage("auth"));
            }
        };

        if let Ok(meta) = fs::symlink_metadata(&backup_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "refusing symlinked or non-regular credential backup {}",
                        backup_path.display()
                    ),
                )
                .with_stage("auth"));
            }
            #[cfg(unix)]
            if meta.uid() != paths.uid {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "credential backup {} is owned by another user",
                        backup_path.display()
                    ),
                )
                .with_stage("auth"));
            }
            #[cfg(windows)]
            patmat::sys_windows::verify_owner_only_path(&backup_path, "auth")?;
        }

        #[cfg(feature = "test-support")]
        if fault_stage.as_deref() == Some("prepare_create") {
            return Err(PatmatError::new(
                ErrorCode::StoreFailure,
                "injected fault: failed to create private credential temp file",
            )
            .with_stage("auth"));
        }

        let payload = format!("{token_hex}\n");
        let tmp_path =
            write_private_synced_temp(&paths.credentials_dir, client_id, payload.as_bytes())?;

        #[cfg(feature = "test-support")]
        if fault_stage.as_deref() == Some("prepare_write_sync") {
            let _ = fs::remove_file(&tmp_path);
            return Err(PatmatError::new(
                ErrorCode::StoreFailure,
                "injected fault: failed to write/sync private credential temp file",
            )
            .with_stage("auth"));
        }

        if had_previous {
            #[cfg(unix)]
            let old_file_res = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&target);
            #[cfg(windows)]
            let old_file_res = patmat::sys_windows::open_private_file_windows(
                &target, true, false, false, false, false,
            );
            let mut old_file = old_file_res.map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!(
                        "cannot open existing credential file {} for backup: {e}",
                        target.display()
                    ),
                )
                .with_stage("auth")
            })?;
            let mut old_bytes = Vec::new();
            if let Err(e) = old_file.read_to_end(&mut old_bytes) {
                let _ = fs::remove_file(&tmp_path);
                return Err(PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!(
                        "cannot read existing credential file {} for backup: {e}",
                        target.display()
                    ),
                )
                .with_stage("auth"));
            }
            let prev_tmp = match write_private_synced_temp(
                &paths.credentials_dir,
                &format!("{client_id}-prev"),
                &old_bytes,
            ) {
                Ok(p) => p,
                Err(err) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err);
                }
            };
            if let Err(e) = fs::rename(&prev_tmp, &backup_path) {
                let _ = fs::remove_file(&prev_tmp);
                let _ = fs::remove_file(&tmp_path);
                return Err(PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!(
                        "failed to stage previous credential backup {}: {e}",
                        backup_path.display()
                    ),
                )
                .with_stage("auth"));
            }
            sync_dir_best_effort(&paths.credentials_dir);
        } else {
            let _ = fs::remove_file(&backup_path);
        }

        Ok(PreparedCredentialFile {
            target,
            tmp_path,
            backup_path,
            credentials_dir: paths.credentials_dir.clone(),
            had_previous,
            published: false,
            committed: false,
            #[cfg(feature = "test-support")]
            fault_stage,
        })
    }

    pub fn target_path(&self) -> &Path {
        &self.target
    }

    #[cfg(feature = "test-support")]
    pub fn should_inject_commit_fault(&self) -> bool {
        self.fault_stage.as_deref() == Some("db_commit")
    }

    pub fn publish(&mut self) -> Result<(), PatmatError> {
        #[cfg(feature = "test-support")]
        if self.fault_stage.as_deref() == Some("publish_rename") {
            let _ = fs::remove_file(&self.tmp_path);
            let _ = fs::remove_file(&self.backup_path);
            return Err(PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "injected fault: failed to publish credential file {}",
                    self.target.display()
                ),
            )
            .with_stage("auth"));
        }

        fs::rename(&self.tmp_path, &self.target).map_err(|e| {
            let _ = fs::remove_file(&self.tmp_path);
            let _ = fs::remove_file(&self.backup_path);
            PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "failed to install credential file {}: {e}",
                    self.target.display()
                ),
            )
            .with_stage("auth")
        })?;
        sync_dir_best_effort(&self.credentials_dir);
        self.published = true;

        #[cfg(feature = "test-support")]
        if self.fault_stage.as_deref() == Some("crash_after_publish_before_commit") {
            std::process::exit(99);
        }

        Ok(())
    }

    pub fn restore_previous(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.tmp_path);
            let _ = fs::remove_file(&self.backup_path);
            return;
        }
        if self.had_previous {
            let _ = fs::rename(&self.backup_path, &self.target);
        } else {
            let _ = fs::remove_file(&self.target);
            let _ = fs::remove_file(&self.backup_path);
        }
        sync_dir_best_effort(&self.credentials_dir);
        self.published = false;
    }

    pub fn finish_committed(&mut self) {
        self.committed = true;

        #[cfg(feature = "test-support")]
        if self.fault_stage.as_deref() == Some("crash_after_commit_before_cleanup") {
            std::process::exit(98);
        }

        let _ = fs::remove_file(&self.backup_path);
        sync_dir_best_effort(&self.credentials_dir);
    }
}

impl Drop for PreparedCredentialFile {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.tmp_path);
            let _ = fs::remove_file(&self.backup_path);
        } else if !self.committed {
            // If dropped after publish without explicit commit confirmation, restore previous.
            self.restore_previous();
        }
    }
}

#[cfg(not(windows))]
fn validate_removable_credential_meta(
    path: &Path,
    meta: &fs::Metadata,
    expected_uid: u32,
    kind_label: &str,
) -> Result<(), PatmatError> {
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "refusing to unlink symlinked or non-regular {kind_label} {}",
                path.display()
            ),
        )
        .with_stage("auth"));
    }
    #[cfg(unix)]
    if meta.uid() != expected_uid {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "refusing to unlink foreign-owned {kind_label} {}",
                path.display()
            ),
        )
        .with_stage("auth"));
    }
    #[cfg(not(unix))]
    let _ = expected_uid;
    Ok(())
}

#[cfg(not(windows))]
fn inspect_optional_removable_credential(
    path: &Path,
    expected_uid: u32,
    kind_label: &str,
) -> Result<Option<FileObjectIdentity>, PatmatError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            validate_removable_credential_meta(path, &meta, expected_uid, kind_label)?;
            Ok(Some(file_identity(&meta)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(PatmatError::new(
            ErrorCode::StoreFailure,
            format!("cannot inspect {kind_label} {}: {e}", path.display()),
        )
        .with_stage("auth")),
    }
}

#[cfg(windows)]
fn inspect_optional_removable_credential(
    path: &Path,
    _expected_uid: u32,
    kind_label: &str,
) -> Result<Option<FileObjectIdentity>, PatmatError> {
    use patmat_core::windows_file_identity::{
        WindowsIdentityError, inspect_regular_file_identity, verify_regular_file_identity,
    };

    let inspected = match inspect_regular_file_identity(path) {
        Ok(info) => info,
        Err(WindowsIdentityError::NotFound) => return Ok(None),
        Err(
            WindowsIdentityError::ReparsePoint
            | WindowsIdentityError::WrongObjectKind { .. }
            | WindowsIdentityError::UnstableIdentity,
        ) => {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "refusing to unlink symlinked or non-regular {kind_label} {}",
                    path.display()
                ),
            )
            .with_stage("auth"));
        }
        Err(e) => {
            return Err(PatmatError::new(
                ErrorCode::StoreFailure,
                format!("cannot inspect {kind_label} {}: {e}", path.display()),
            )
            .with_stage("auth"));
        }
    };
    patmat::sys_windows::verify_owner_only_path(path, "auth")?;
    if let Err(e) = verify_regular_file_identity(path, inspected.identity) {
        let code = match e {
            WindowsIdentityError::ReparsePoint
            | WindowsIdentityError::WrongObjectKind { .. }
            | WindowsIdentityError::IdentityMismatch { .. }
            | WindowsIdentityError::UnstableIdentity => ErrorCode::AuthDenied,
            WindowsIdentityError::NotFound | WindowsIdentityError::Io(_) => ErrorCode::StoreFailure,
        };
        return Err(PatmatError::new(
            code,
            format!(
                "{kind_label} {} changed during verification: {e}",
                path.display()
            ),
        )
        .with_stage("auth"));
    }
    Ok(Some(inspected.identity))
}

#[cfg(not(windows))]
fn verify_credentials_dir_identity(
    credentials_dir: &Path,
    expected_uid: u32,
    expected_identity: Option<FileObjectIdentity>,
) -> Result<FileObjectIdentity, PatmatError> {
    if expected_identity.is_none() {
        ensure_private_dir(credentials_dir, expected_uid)?;
    }
    let meta = fs::symlink_metadata(credentials_dir).map_err(|e| {
        if expected_identity.is_some() && e.kind() == std::io::ErrorKind::NotFound {
            PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "credentials directory {} disappeared during credential removal",
                    credentials_dir.display()
                ),
            )
            .with_stage("auth")
        } else {
            PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "cannot inspect credentials directory {}: {e}",
                    credentials_dir.display()
                ),
            )
            .with_stage("auth")
        }
    })?;
    #[cfg(unix)]
    let dir_unsafe = meta.file_type().is_symlink()
        || !meta.file_type().is_dir()
        || meta.uid() != expected_uid
        || (meta.permissions().mode() & 0o077) != 0;
    #[cfg(not(unix))]
    let dir_unsafe = meta.file_type().is_symlink() || !meta.file_type().is_dir();
    if dir_unsafe {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "refusing unsafe credentials directory {}",
                credentials_dir.display()
            ),
        )
        .with_stage("auth"));
    }
    let identity = file_identity(&meta);
    if let Some(expected) = expected_identity {
        if identity != expected {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "credentials directory {} was replaced during credential removal",
                    credentials_dir.display()
                ),
            )
            .with_stage("auth"));
        }
    }
    Ok(identity)
}

#[cfg(windows)]
fn verify_credentials_dir_identity(
    credentials_dir: &Path,
    expected_uid: u32,
    expected_identity: Option<FileObjectIdentity>,
) -> Result<FileObjectIdentity, PatmatError> {
    use patmat_core::windows_file_identity::{
        WindowsIdentityError, inspect_dir_identity, verify_dir_identity,
    };

    if expected_identity.is_none() {
        ensure_private_dir(credentials_dir, expected_uid)?;
    }
    let inspected = match inspect_dir_identity(credentials_dir) {
        Ok(info) => info,
        Err(WindowsIdentityError::NotFound) => {
            let msg = if expected_identity.is_some() {
                format!(
                    "credentials directory {} disappeared during credential removal",
                    credentials_dir.display()
                )
            } else {
                format!(
                    "cannot inspect credentials directory {}: path not found",
                    credentials_dir.display()
                )
            };
            return Err(PatmatError::new(ErrorCode::StoreFailure, msg).with_stage("auth"));
        }
        Err(
            WindowsIdentityError::ReparsePoint
            | WindowsIdentityError::WrongObjectKind { .. }
            | WindowsIdentityError::UnstableIdentity,
        ) => {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "refusing unsafe credentials directory {}",
                    credentials_dir.display()
                ),
            )
            .with_stage("auth"));
        }
        Err(e) => {
            return Err(PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "cannot inspect credentials directory {}: {e}",
                    credentials_dir.display()
                ),
            )
            .with_stage("auth"));
        }
    };
    patmat::sys_windows::verify_owner_only_path(credentials_dir, "auth")?;
    if let Err(e) = verify_dir_identity(credentials_dir, inspected.identity) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "credentials directory {} changed during verification: {e}",
                credentials_dir.display()
            ),
        )
        .with_stage("auth"));
    }
    if let Some(expected) = expected_identity {
        if inspected.identity != expected {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "credentials directory {} was replaced during credential removal",
                    credentials_dir.display()
                ),
            )
            .with_stage("auth"));
        }
    }
    Ok(inspected.identity)
}

fn sanitize_client_id_for_log(client_id: &str) -> String {
    let cleaned: String = client_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn sync_verified_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(dir)
    {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Reversible 2-phase credential file removal for coordinated `manage revoke` (F7).
pub struct PreparedCredentialRemoval {
    client_id: String,
    target: PathBuf,
    backup_path: PathBuf,
    credentials_dir: PathBuf,
    uid: u32,
    dir_identity: FileObjectIdentity,
    staged_identity: Option<FileObjectIdentity>,
    moved: bool,
    committed: bool,
    last_error: Option<PatmatError>,
    #[cfg(feature = "test-support")]
    fault_stage: Option<String>,
}

impl PreparedCredentialRemoval {
    pub fn prepare(paths: &RuntimePaths, client_id: &str) -> Result<Self, PatmatError> {
        let dir_identity =
            verify_credentials_dir_identity(&paths.credentials_dir, paths.uid, None)?;
        let target = credential_file_path(paths, client_id);
        let backup_path = credential_backup_path(paths, client_id);
        inspect_optional_removable_credential(&target, paths.uid, "credential file")?;
        inspect_optional_removable_credential(&backup_path, paths.uid, "credential backup")?;
        #[cfg(feature = "test-support")]
        let fault_stage = take_test_pair_fault(paths);
        Ok(PreparedCredentialRemoval {
            client_id: client_id.to_string(),
            target,
            backup_path,
            credentials_dir: paths.credentials_dir.clone(),
            uid: paths.uid,
            dir_identity,
            staged_identity: None,
            moved: false,
            committed: false,
            last_error: None,
            #[cfg(feature = "test-support")]
            fault_stage,
        })
    }

    #[cfg(feature = "test-support")]
    pub fn should_inject_commit_fault(&self) -> bool {
        self.fault_stage.as_deref() == Some("revoke_db_commit")
    }

    pub fn stage_remove(&mut self) -> Result<bool, PatmatError> {
        verify_credentials_dir_identity(&self.credentials_dir, self.uid, Some(self.dir_identity))?;
        let backup_id = inspect_optional_removable_credential(
            &self.backup_path,
            self.uid,
            "credential backup",
        )?;
        let target_id =
            inspect_optional_removable_credential(&self.target, self.uid, "credential file")?;
        match target_id {
            Some(tid) => {
                fs::rename(&self.target, &self.backup_path).map_err(|e| {
                    PatmatError::new(
                        ErrorCode::StoreFailure,
                        format!(
                            "failed to stage credential file removal {}: {e}",
                            self.target.display()
                        ),
                    )
                    .with_stage("auth")
                })?;
                sync_verified_dir_best_effort(&self.credentials_dir);
                self.staged_identity = Some(tid);
                self.moved = true;
                #[cfg(feature = "test-support")]
                if self.fault_stage.as_deref() == Some("revoke_crash_after_stage_before_commit") {
                    std::process::exit(97);
                }
                Ok(true)
            }
            None => {
                if let Some(bid) = backup_id {
                    #[cfg(windows)]
                    {
                        use patmat_core::windows_file_identity::{
                            WindowsIdentityError, remove_regular_file_if_identity_matches,
                        };
                        match remove_regular_file_if_identity_matches(&self.backup_path, Some(bid))
                        {
                            Ok(_) | Err(WindowsIdentityError::NotFound) => {}
                            Err(
                                WindowsIdentityError::ReparsePoint
                                | WindowsIdentityError::WrongObjectKind { .. }
                                | WindowsIdentityError::IdentityMismatch { .. }
                                | WindowsIdentityError::UnstableIdentity,
                            ) => {
                                return Err(PatmatError::new(
                                    ErrorCode::AuthDenied,
                                    format!(
                                        "stale credential backup {} changed or became unsafe before cleanup",
                                        self.backup_path.display()
                                    ),
                                )
                                .with_stage("auth"));
                            }
                            Err(WindowsIdentityError::Io(e)) => {
                                return Err(PatmatError::new(
                                    ErrorCode::StoreFailure,
                                    format!(
                                        "failed to remove stale credential backup {}: {e}",
                                        self.backup_path.display()
                                    ),
                                )
                                .with_stage("auth"));
                            }
                        }
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = bid;
                        if let Err(e) = fs::remove_file(&self.backup_path) {
                            if e.kind() != std::io::ErrorKind::NotFound {
                                return Err(PatmatError::new(
                                    ErrorCode::StoreFailure,
                                    format!(
                                        "failed to remove stale credential backup {}: {e}",
                                        self.backup_path.display()
                                    ),
                                )
                                .with_stage("auth"));
                            }
                        }
                    }
                    sync_verified_dir_best_effort(&self.credentials_dir);
                }
                Ok(false)
            }
        }
    }

    pub fn try_restore(&mut self) -> Result<(), PatmatError> {
        if !self.moved {
            return Ok(());
        }
        verify_credentials_dir_identity(&self.credentials_dir, self.uid, Some(self.dir_identity))?;
        let backup_id = inspect_optional_removable_credential(
            &self.backup_path,
            self.uid,
            "credential backup",
        )?
        .ok_or_else(|| {
            PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "staged credential backup {} disappeared before restore",
                    self.backup_path.display()
                ),
            )
            .with_stage("auth")
        })?;
        if let Some(expected_id) = self.staged_identity {
            if backup_id != expected_id {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "staged credential backup {} identity changed before restore",
                        self.backup_path.display()
                    ),
                )
                .with_stage("auth"));
            }
        }
        inspect_optional_removable_credential(&self.target, self.uid, "credential file")?;
        fs::rename(&self.backup_path, &self.target).map_err(|e| {
            PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "failed to restore staged credential file {}: {e}",
                    self.target.display()
                ),
            )
            .with_stage("auth")
        })?;
        sync_verified_dir_best_effort(&self.credentials_dir);
        self.moved = false;
        self.staged_identity = None;
        Ok(())
    }

    pub fn restore(&mut self) {
        if let Err(err) = self.try_restore() {
            eprintln!(
                "patmat: credential_removal_restore_error: client={} code={}",
                sanitize_client_id_for_log(&self.client_id),
                err.code
            );
            self.moved = false;
            self.staged_identity = None;
            self.last_error = Some(err);
        }
    }

    pub fn try_finish_committed(&mut self) -> Result<(), PatmatError> {
        self.committed = true;
        if !self.moved {
            return Ok(());
        }
        verify_credentials_dir_identity(&self.credentials_dir, self.uid, Some(self.dir_identity))?;
        let Some(backup_id) = inspect_optional_removable_credential(
            &self.backup_path,
            self.uid,
            "credential backup",
        )?
        else {
            self.moved = false;
            self.staged_identity = None;
            return Ok(());
        };
        if let Some(expected_id) = self.staged_identity {
            if backup_id != expected_id {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "staged credential backup {} identity changed before cleanup",
                        self.backup_path.display()
                    ),
                )
                .with_stage("auth"));
            }
        }
        #[cfg(windows)]
        {
            use patmat_core::windows_file_identity::{
                WindowsIdentityError, remove_regular_file_if_identity_matches,
            };
            match remove_regular_file_if_identity_matches(
                &self.backup_path,
                self.staged_identity.or(Some(backup_id)),
            ) {
                Ok(_) | Err(WindowsIdentityError::NotFound) => {}
                Err(
                    WindowsIdentityError::ReparsePoint
                    | WindowsIdentityError::WrongObjectKind { .. }
                    | WindowsIdentityError::IdentityMismatch { .. }
                    | WindowsIdentityError::UnstableIdentity,
                ) => {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "staged credential backup {} identity changed before cleanup",
                            self.backup_path.display()
                        ),
                    )
                    .with_stage("auth"));
                }
                Err(WindowsIdentityError::Io(e)) => {
                    return Err(PatmatError::new(
                        ErrorCode::StoreFailure,
                        format!(
                            "failed to remove staged credential backup {}: {e}",
                            self.backup_path.display()
                        ),
                    )
                    .with_stage("auth"));
                }
            }
        }
        #[cfg(not(windows))]
        if let Err(e) = fs::remove_file(&self.backup_path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!(
                        "failed to remove staged credential backup {}: {e}",
                        self.backup_path.display()
                    ),
                )
                .with_stage("auth"));
            }
        }
        sync_verified_dir_best_effort(&self.credentials_dir);
        self.moved = false;
        self.staged_identity = None;
        Ok(())
    }

    pub fn finish_committed(&mut self) {
        if let Err(err) = self.try_finish_committed() {
            eprintln!(
                "patmat: credential_removal_finish_error: client={} code={}",
                sanitize_client_id_for_log(&self.client_id),
                err.code
            );
            self.moved = false;
            self.staged_identity = None;
            self.last_error = Some(err);
        }
    }

    #[cfg(test)]
    fn last_error(&self) -> Option<&PatmatError> {
        self.last_error.as_ref()
    }
}

impl Drop for PreparedCredentialRemoval {
    fn drop(&mut self) {
        if self.moved && !self.committed && self.last_error.is_none() {
            self.restore();
        }
    }
}

/// Atomically write a 64-hex-char + LF credential file with mode `0600` using exclusive creation
/// (`O_CREAT | O_EXCL | O_NOFOLLOW`) inside the verified `0700` credentials directory (Q6, Q22).
#[allow(dead_code)]
pub fn write_credential_file(
    paths: &RuntimePaths,
    client_id: &str,
    token_hex: &str,
) -> Result<PathBuf, PatmatError> {
    let mut prepared = PreparedCredentialFile::prepare(paths, client_id, token_hex)?;
    prepared.publish()?;
    prepared.finish_committed();
    Ok(prepared.target_path().to_path_buf())
}

/// Read and validate a per-desktop credential file, rejecting symlinks, foreign owners, unsafe
/// permissions, or malformed contents (rulings Q6, Q22).
pub fn read_credential_file(paths: &RuntimePaths, client_id: &str) -> Result<String, PatmatError> {
    if desktop_display_name(client_id).is_none() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("unknown management desktop client: {client_id}"),
        )
        .with_stage("auth"));
    }
    ensure_private_dir(&paths.credentials_dir, paths.uid)?;
    let path = credential_file_path(paths, client_id);
    let meta = fs::symlink_metadata(&path).map_err(|_| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            format!("desktop client {client_id} is not paired (credential file missing)"),
        )
        .with_stage("auth")
        .with_next_step(format!(
            "Run `patmat manage pair {client_id} --app <app-bundle-path>` from a terminal."
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "refusing non-regular or symlinked credential file {}",
                path.display()
            ),
        )
        .with_stage("auth"));
    }
    #[cfg(unix)]
    {
        if meta.uid() != paths.uid {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "credential file {} is owned by another user",
                    path.display()
                ),
            )
            .with_stage("auth"));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "credential file {} has unsafe permissions {:04o}; expected 0600",
                    path.display(),
                    mode
                ),
            )
            .with_stage("auth"));
        }
    }
    #[cfg(windows)]
    patmat::sys_windows::verify_owner_only_path(&path, "auth")?;
    #[cfg(unix)]
    let file_res = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path);
    #[cfg(windows)]
    let file_res =
        patmat::sys_windows::open_private_file_windows(&path, true, false, false, false, false);
    let mut file = file_res.map_err(|e| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot open credential file {}: {e}", path.display()),
        )
        .with_stage("auth")
    })?;
    let mut raw = String::new();
    file.read_to_string(&mut raw).map_err(|e| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot read credential file {}: {e}", path.display()),
        )
        .with_stage("auth")
    })?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if !is_valid_credential_hex(trimmed) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("malformed credential file for {client_id}"),
        )
        .with_stage("auth"));
    }
    Ok(trimmed.to_string())
}

/// Remove the attributable credential file for `client_id` on revocation (rulings Q22).
#[allow(dead_code)]
pub fn remove_credential_file(paths: &RuntimePaths, client_id: &str) -> Result<bool, PatmatError> {
    let path = credential_file_path(paths, client_id);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "refusing to unlink symlinked credential file {}",
                        path.display()
                    ),
                )
                .with_stage("auth"));
            }
            #[cfg(unix)]
            if meta.uid() != paths.uid {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "refusing to unlink foreign-owned credential file {}",
                        path.display()
                    ),
                )
                .with_stage("auth"));
            }
            #[cfg(windows)]
            patmat::sys_windows::verify_owner_only_path(&path, "auth")?;
            fs::remove_file(&path).map_err(|e| {
                PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!("failed to remove credential file {}: {e}", path.display()),
                )
                .with_stage("auth")
            })?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(PatmatError::new(
            ErrorCode::StoreFailure,
            format!("cannot inspect credential file {}: {e}", path.display()),
        )
        .with_stage("auth")),
    }
}

/// Check whether the current client process has an accessible controlling terminal `/dev/tty`
/// (rulings Q21). Returns the resolved TTY device path when available.
pub fn probe_client_tty() -> Option<String> {
    #[cfg(unix)]
    {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open("/dev/tty")
            .ok()?;
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        if unsafe { libc::isatty(fd) } != 1 {
            return None;
        }
        let ptr = unsafe { libc::ttyname(fd) };
        if ptr.is_null() {
            return Some("/dev/tty".to_string());
        }
        let cstr = unsafe { CStr::from_ptr(ptr) };
        Some(cstr.to_string_lossy().into_owned())
    }
    #[cfg(windows)]
    {
        patmat::windows_auth::current_console_binding_label()
    }
}

/// Check via kernel process inspection whether `pid` has a controlling terminal device (`pbi_tdev`).
#[cfg(target_os = "macos")]
pub fn peer_has_controlling_tty(pid: u32) -> bool {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast::<libc::c_void>(),
            size,
        )
    };
    if rc < size {
        return false;
    }
    // NODEV is -1 (0xffffffff as u32) on Darwin (`e_tdev` on `proc_bsdinfo`).
    info.e_tdev != 0 && info.e_tdev != u32::MAX
}

#[cfg(target_os = "linux")]
pub fn peer_has_controlling_tty(pid: u32) -> bool {
    crate::sys_linux::peer_has_controlling_tty(pid)
}

#[cfg(windows)]
pub fn peer_has_controlling_tty(pid: u32) -> bool {
    patmat::windows_auth::peer_has_interactive_console(pid)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn peer_has_controlling_tty(_pid: u32) -> bool {
    false
}

/// Query executable path for `pid` via kernel `proc_pidpath` on macOS or `/proc/<pid>/exe` on Linux.
#[cfg(target_os = "macos")]
pub fn process_executable_path(pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let mut buf = [0u8; 4096];
    let rc = unsafe {
        libc::proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    if rc <= 0 {
        return None;
    }
    let slice = &buf[..(rc as usize).min(buf.len())];
    String::from_utf8(slice.to_vec()).ok()
}

/// Kernel-verified identity of the invoking CLI instance (direct parent process of `patmat-rs`)
/// used to bind a continuous CLI management session (Issue #35 AC3; ADR 0005 / Q22 / Q28).
///
/// Binding to `(bound_pid, bound_start_time_us, bound_tdev, bound_executable)` strictly prevents:
/// - environment variable copy inheritance (different parent PID / start_time / TTY),
/// - child process / subshell inheritance (`peer.ppid != bound_pid`),
/// - reopened terminal / shell in the same TTY/pane (different PID and/or `start_time_us`),
/// - sub-agent inheritance (different pane/TTY/PID plus explicit sub-agent rejection).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliProcessBinding {
    pub bound_pid: u32,
    pub bound_start_time_us: u64,
    pub bound_tdev: u32,
    pub bound_executable: PathBuf,
    pub bound_tty: Option<String>,
}

#[cfg(target_os = "macos")]
fn read_bsd_info(pid: u32) -> Option<libc::proc_bsdinfo> {
    if pid == 0 {
        return None;
    }
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast::<libc::c_void>(),
            size,
        )
    };
    if rc < size { None } else { Some(info) }
}

#[cfg(target_os = "macos")]
fn bsd_start_time_us(info: &libc::proc_bsdinfo) -> u64 {
    info.pbi_start_tvsec
        .saturating_mul(1_000_000)
        .saturating_add(info.pbi_start_tvusec)
}

/// Inspect the kernel process table to derive a verifiable CLI instance binding for `peer_pid`
/// without requiring a client-supplied TTY path string (used when validating active
/// `ManagementAuth::CliSession` calls on every IPC request).
#[cfg(target_os = "macos")]
pub fn inspect_cli_process_binding_from_kernel(
    peer_pid: Option<u32>,
    expected_uid: u32,
) -> Result<CliProcessBinding, String> {
    let peer_pid = peer_pid.ok_or_else(|| "missing kernel IPC peer PID".to_string())?;
    let peer_info = read_bsd_info(peer_pid)
        .ok_or_else(|| format!("unable to inspect kernel process info for peer pid {peer_pid}"))?;
    if peer_info.pbi_uid != expected_uid {
        return Err("peer UID mismatch".to_string());
    }
    if peer_info.e_tdev == 0 || peer_info.e_tdev == u32::MAX {
        return Err("peer has no controlling interactive terminal (/dev/tty)".to_string());
    }
    let parent_pid = peer_info.pbi_ppid;
    if parent_pid <= 1 || parent_pid == peer_pid {
        return Err("invoking CLI has no verifiable parent instance (ppid <= 1)".to_string());
    }
    let parent_info = read_bsd_info(parent_pid).ok_or_else(|| {
        format!("unable to inspect kernel process info for parent pid {parent_pid}")
    })?;
    if parent_info.pbi_uid != expected_uid {
        return Err("parent CLI process is owned by a different user".to_string());
    }
    if parent_info.e_tdev != peer_info.e_tdev {
        return Err("parent CLI process does not share the same controlling TTY".to_string());
    }
    let peer_start = bsd_start_time_us(&peer_info);
    let parent_start = bsd_start_time_us(&parent_info);
    if parent_start > peer_start {
        return Err("detected process start-time inversion (possible PID reuse)".to_string());
    }
    let parent_exe_raw = process_executable_path(parent_pid as i32)
        .ok_or_else(|| format!("unable to resolve executable path for parent pid {parent_pid}"))?;
    let bound_executable =
        fs::canonicalize(&parent_exe_raw).unwrap_or_else(|_| PathBuf::from(parent_exe_raw));
    Ok(CliProcessBinding {
        bound_pid: parent_pid,
        bound_start_time_us: parent_start,
        bound_tdev: parent_info.e_tdev,
        bound_executable,
        bound_tty: None,
    })
}

#[cfg(target_os = "linux")]
pub fn inspect_cli_process_binding_from_kernel(
    peer_pid: Option<u32>,
    expected_uid: u32,
) -> Result<CliProcessBinding, String> {
    crate::sys_linux::inspect_cli_process_binding_from_kernel(peer_pid, expected_uid)
}

#[cfg(windows)]
pub fn inspect_cli_process_binding_from_kernel(
    peer_pid: Option<u32>,
    _expected_uid: u32,
) -> Result<CliProcessBinding, String> {
    let win = patmat::windows_auth::inspect_windows_cli_binding_from_kernel(peer_pid)?;
    Ok(CliProcessBinding {
        bound_pid: win.bound_pid,
        bound_start_time_us: win.bound_start_time_us,
        bound_tdev: win.bound_console_token,
        bound_executable: win.bound_executable,
        bound_tty: win.bound_console_label,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn inspect_cli_process_binding_from_kernel(
    _peer_pid: Option<u32>,
    _expected_uid: u32,
) -> Result<CliProcessBinding, String> {
    Err("kernel CLI instance binding is not supported on this platform".to_string())
}

/// Inspect the kernel process table to derive a verifiable CLI instance binding for `peer_pid`.
/// Returns `Err(reason)` when reliable binding is unavailable (e.g., no controlling TTY, reparented
/// to PID 1, UID mismatch, PID reuse inversion, or unreadable parent executable) so callers fall
/// back strictly to per-operation local user authentication.
#[cfg(target_os = "macos")]
pub fn inspect_cli_process_binding(
    peer_pid: Option<u32>,
    expected_uid: u32,
    client_tty_path: Option<&str>,
) -> Result<CliProcessBinding, String> {
    let tty_str = client_tty_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "client has no interactive controlling terminal (/dev/tty)".to_string())?;
    let mut binding = inspect_cli_process_binding_from_kernel(peer_pid, expected_uid)?;
    binding.bound_tty = Some(tty_str.to_string());
    Ok(binding)
}

#[cfg(target_os = "linux")]
pub fn inspect_cli_process_binding(
    peer_pid: Option<u32>,
    expected_uid: u32,
    client_tty_path: Option<&str>,
) -> Result<CliProcessBinding, String> {
    crate::sys_linux::inspect_cli_process_binding(peer_pid, expected_uid, client_tty_path)
}

#[cfg(windows)]
pub fn inspect_cli_process_binding(
    peer_pid: Option<u32>,
    _expected_uid: u32,
    client_tty_path: Option<&str>,
) -> Result<CliProcessBinding, String> {
    let win = patmat::windows_auth::inspect_windows_cli_binding(peer_pid, client_tty_path)?;
    Ok(CliProcessBinding {
        bound_pid: win.bound_pid,
        bound_start_time_us: win.bound_start_time_us,
        bound_tdev: win.bound_console_token,
        bound_executable: win.bound_executable,
        bound_tty: win.bound_console_label,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn inspect_cli_process_binding(
    _peer_pid: Option<u32>,
    _expected_uid: u32,
    _client_tty_path: Option<&str>,
) -> Result<CliProcessBinding, String> {
    Err("kernel CLI instance binding is not supported on this platform".to_string())
}

/// Verify via the kernel process table that the bound CLI instance is still alive with the exact
/// same `(pid, start_time_us, tdev, executable)`. Returns `false` immediately upon process exit
/// or PID reuse.
#[cfg(target_os = "macos")]
pub fn is_bound_process_alive(binding: &CliProcessBinding, expected_uid: u32) -> bool {
    let Some(info) = read_bsd_info(binding.bound_pid) else {
        return false;
    };
    if info.pbi_uid != expected_uid {
        return false;
    }
    if bsd_start_time_us(&info) != binding.bound_start_time_us {
        return false;
    }
    if info.e_tdev != binding.bound_tdev {
        return false;
    }
    let Some(raw_exe) = process_executable_path(binding.bound_pid as i32) else {
        return false;
    };
    let canon_exe = fs::canonicalize(&raw_exe).unwrap_or_else(|_| PathBuf::from(raw_exe));
    canon_exe == binding.bound_executable
}

#[cfg(target_os = "linux")]
pub fn is_bound_process_alive(binding: &CliProcessBinding, expected_uid: u32) -> bool {
    crate::sys_linux::is_bound_process_alive(binding, expected_uid)
}

#[cfg(windows)]
pub fn is_bound_process_alive(binding: &CliProcessBinding, _expected_uid: u32) -> bool {
    let win = patmat::windows_auth::WindowsCliBinding {
        bound_pid: binding.bound_pid,
        bound_start_time_us: binding.bound_start_time_us,
        bound_console_token: binding.bound_tdev,
        bound_executable: binding.bound_executable.clone(),
        bound_console_label: binding.bound_tty.clone(),
    };
    patmat::windows_auth::is_windows_bound_process_alive(&win)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn is_bound_process_alive(_binding: &CliProcessBinding, _expected_uid: u32) -> bool {
    false
}

/// Test-only daemon authorization policy read from `<state_dir>/test_auth_policy.json` ONLY when
/// compiled with `--features test-support` AND running in isolated `PATMAT_TEST_MODE=1`.
#[cfg(feature = "test-support")]
#[derive(Clone, Debug, Deserialize)]
struct TestAuthPolicy {
    /// `"approve"`, `"deny"`, `"timeout"`, or `"require_tty"`.
    mode: String,
    #[serde(default)]
    require_tty: bool,
}

/// Test-only daemon desktop origin policy read from `<state_dir>/test_origin_policy.json` ONLY
/// when compiled with `--features test-support` AND running in isolated `PATMAT_TEST_MODE=1`.
#[cfg(feature = "test-support")]
#[derive(Clone, Debug, Deserialize)]
struct TestOriginPolicy {
    /// Legacy `#11` mock client allowance used ONLY when `chains` has no entry for `client_id`
    /// and `default_chain` is `None`. `#16`–`#19` desktop tests MUST populate `chains` so the
    /// real `evaluate_origin_with_invariants` + `DesktopProfile::evaluate_origin` pipeline runs.
    #[serde(default)]
    allowed_clients: Vec<String>,
    #[serde(default)]
    allow_mock_bundles: bool,
    #[serde(default)]
    deny_reason: Option<String>,
    /// Per-client synthetic `VerifiedChain` fixtures evaluated through the full production
    /// provenance & `DesktopProfile::evaluate_origin` pipeline.
    #[serde(default)]
    chains: HashMap<String, VerifiedChain>,
    /// Optional fallback `VerifiedChain` fixture when `chains` has no per-client entry.
    #[serde(default)]
    default_chain: Option<VerifiedChain>,
    /// Optional mock-origin clients marked as having ambiguous provenance for testing AC2
    /// independent local user confirmation on sensitive Phase 3 operations.
    #[serde(default)]
    ambiguous_clients: Vec<String>,
    /// Optional custom ambiguity description for `ambiguous_clients`.
    #[serde(default)]
    ambiguous_reason: Option<String>,
}

#[cfg(feature = "test-support")]
fn record_test_auth_event(
    paths: &RuntimePaths,
    kind: &str,
    subject: &str,
    operation: &str,
    outcome: &str,
) {
    if !paths.test_mode {
        return;
    }
    let log_path = paths.state_dir.join("test_auth_events.jsonl");
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
    {
        let _ = writeln!(
            f,
            "{}",
            json!({
                "kind": kind,
                "subject": subject,
                "operation": operation,
                "outcome": outcome,
            })
        );
    }
}

/// Perform independent local user confirmation for a newly added sensitive Phase 3 management
/// operation initiated by a paired desktop client whose valid launch chain still has provenance
/// ambiguity (Issue #35 AC2; ADR 0005 / Q5 / Q29).
///
/// Unlike CLI auth, desktop-origin confirmation does NOT require a terminal TTY on the desktop
/// MCP peer, because the macOS `LocalAuthentication` prompt is presented directly to the local
/// logged-in user. Cancelling or denying MUST return `ErrorCode::AuthDenied` BEFORE any state
/// mutation or host call occurs.
pub fn verify_sensitive_operation_local_auth(
    #[allow(unused_variables)] paths: &RuntimePaths,
    client_id: &str,
    operation: &str,
    target_summary: Option<&str>,
) -> Result<(), PatmatError> {
    let clean_client = sanitize_single_line(client_id).unwrap_or_else(|_| "desktop".into());
    let clean_op = sanitize_single_line(operation).unwrap_or_else(|_| "manage".into());
    let reason = match target_summary
        .and_then(|t| sanitize_single_line(t).ok())
        .filter(|s| !s.is_empty())
    {
        Some(t) => {
            format!("Confirm sensitive {clean_op} ({t}) requested by {clean_client}")
        }
        None => format!("Confirm sensitive {clean_op} requested by {clean_client}"),
    };

    #[cfg(feature = "test-support")]
    if paths.test_mode {
        let _ = fs::write(paths.state_dir.join("test_last_auth_reason.txt"), &reason);
        let sensitive_policy_path = paths.state_dir.join("test_sensitive_auth_policy.json");
        let policy_path = if sensitive_policy_path.exists() {
            sensitive_policy_path
        } else {
            paths.state_dir.join("test_auth_policy.json")
        };
        let raw = fs::read_to_string(&policy_path).map_err(|_| {
            record_test_auth_event(paths, "sensitive_desktop", &clean_client, &clean_op, "denied");
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "independent local confirmation denied for sensitive operation {clean_op} from {clean_client}"
                ),
            )
            .with_stage("auth")
        })?;
        let policy: TestAuthPolicy = serde_json::from_str(&raw).map_err(|e| {
            record_test_auth_event(
                paths,
                "sensitive_desktop",
                &clean_client,
                &clean_op,
                "denied",
            );
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("invalid test authorization policy: {e}"),
            )
            .with_stage("auth")
        })?;
        return match policy.mode.as_str() {
            "approve" | "require_tty" => {
                record_test_auth_event(
                    paths,
                    "sensitive_desktop",
                    &clean_client,
                    &clean_op,
                    "approved",
                );
                Ok(())
            }
            "timeout" => {
                record_test_auth_event(
                    paths,
                    "sensitive_desktop",
                    &clean_client,
                    &clean_op,
                    "timeout",
                );
                Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "independent local confirmation for sensitive operation {clean_op} timed out after 60s; no side effects occurred"
                    ),
                )
                .with_stage("auth"))
            }
            _ => {
                record_test_auth_event(
                    paths,
                    "sensitive_desktop",
                    &clean_client,
                    &clean_op,
                    "denied",
                );
                Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "independent local confirmation cancelled or denied for sensitive operation {clean_op} from {clean_client}; no side effects occurred"
                    ),
                )
                .with_stage("auth"))
            }
        };
    }

    evaluate_native_local_auth(&reason, None, None)
}

/// Perform daemon-side local user authentication for an explicit management CLI invocation (Q21).
pub fn verify_cli_local_auth(
    #[allow(unused_variables)] paths: &RuntimePaths,
    peer_pid: Option<u32>,
    verb: &str,
    target_summary: Option<&str>,
    client_tty_path: Option<&str>,
) -> Result<(), PatmatError> {
    let clean_verb = sanitize_single_line(verb).unwrap_or_else(|_| "manage".into());
    let reason = match target_summary
        .and_then(|t| sanitize_single_line(t).ok())
        .filter(|s| !s.is_empty())
    {
        Some(t) => format!("Authorize patmat manage {clean_verb} ({t})"),
        None => format!("Authorize patmat manage {clean_verb}"),
    };

    #[cfg(feature = "test-support")]
    if paths.test_mode {
        let _ = fs::write(paths.state_dir.join("test_last_auth_reason.txt"), &reason);
        let policy_path = paths.state_dir.join("test_auth_policy.json");
        let raw = fs::read_to_string(&policy_path).map_err(|_| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                "local user authentication denied (no test authorization policy configured)",
            )
            .with_stage("auth")
        })?;
        let policy: TestAuthPolicy = serde_json::from_str(&raw).map_err(|e| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("invalid test authorization policy: {e}"),
            )
            .with_stage("auth")
        })?;
        if policy.require_tty || policy.mode == "require_tty" {
            let has_client_tty = client_tty_path.is_some_and(|s| !s.is_empty());
            let has_peer_tty = peer_pid.is_some_and(peer_has_controlling_tty);
            if !has_client_tty || !has_peer_tty {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "management CLI requires an interactive controlling terminal (/dev/tty)",
                )
                .with_stage("auth"));
            }
        }
        return match policy.mode.as_str() {
            "approve" | "require_tty" => {
                record_test_auth_event(paths, "cli", "cli", &clean_verb, "approved");
                Ok(())
            }
            "timeout" => {
                record_test_auth_event(paths, "cli", "cli", &clean_verb, "timeout");
                Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "local user authentication timed out after 60s",
                )
                .with_stage("auth"))
            }
            _ => {
                record_test_auth_event(paths, "cli", "cli", &clean_verb, "denied");
                Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "local user authentication denied by user",
                )
                .with_stage("auth"))
            }
        };
    }

    // Production path (rulings Q21):
    // 1. Require a verified controlling terminal on both client and kernel peer process.
    let has_client_tty = client_tty_path.is_some_and(|s| !s.is_empty());
    let has_peer_tty = peer_pid.is_some_and(peer_has_controlling_tty);
    if !has_client_tty || !has_peer_tty {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "management CLI requires an interactive controlling terminal (/dev/tty)",
        )
        .with_stage("auth")
        .with_next_step("Run `patmat manage ...` from an interactive terminal session."));
    }

    // 2. Require fresh OS-native local user authentication (macOS LocalAuthentication / Linux Polkit or PAM TTY).
    evaluate_native_local_auth(&reason, peer_pid, client_tty_path)
}

#[cfg(target_os = "macos")]
fn evaluate_native_local_auth(
    reason: &str,
    _peer_pid: Option<u32>,
    _client_tty_path: Option<&str>,
) -> Result<(), PatmatError> {
    let c_reason = CString::new(reason).unwrap_or_else(|_| {
        CString::new("Authorize patmat management operation").expect("literal has no NUL")
    });
    let mut err_buf = [0 as libc::c_char; 512];
    let rc = unsafe {
        patmat_la_authenticate(
            c_reason.as_ptr(),
            AUTH_TIMEOUT_SECS,
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let detail = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let msg = if detail.is_empty() {
        "local user authentication denied".to_string()
    } else {
        format!("local user authentication denied: {detail}")
    };
    Err(PatmatError::new(ErrorCode::AuthDenied, msg).with_stage("auth"))
}

#[cfg(target_os = "linux")]
fn evaluate_native_local_auth(
    reason: &str,
    peer_pid: Option<u32>,
    client_tty_path: Option<&str>,
) -> Result<(), PatmatError> {
    crate::linux_auth::evaluate_native_linux_auth(
        reason,
        peer_pid,
        client_tty_path,
        AUTH_TIMEOUT_SECS,
    )
}

#[cfg(windows)]
fn evaluate_native_local_auth(
    reason: &str,
    _peer_pid: Option<u32>,
    _client_tty_path: Option<&str>,
) -> Result<(), PatmatError> {
    patmat::windows_auth::evaluate_native_local_auth(reason)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn evaluate_native_local_auth(
    _reason: &str,
    _peer_pid: Option<u32>,
    _client_tty_path: Option<&str>,
) -> Result<(), PatmatError> {
    Err(PatmatError::new(
        ErrorCode::AuthDenied,
        "local user authentication is not supported on this platform",
    )
    .with_stage("auth"))
}

/// Verify an installed desktop application bundle during `patmat manage pair` (rulings Q22, P0-A).
pub fn inspect_desktop_app_bundle(
    #[allow(unused_variables)] paths: &RuntimePaths,
    app_path: &str,
    expected: &ExpectedIdentity,
) -> Result<InspectedBundle, PatmatError> {
    let p = Path::new(app_path);
    if !p.is_absolute() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("--app must be an absolute path to a .app bundle: {app_path}"),
        )
        .with_stage("auth"));
    }
    let sym = fs::symlink_metadata(p).map_err(|e| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("application bundle {app_path} does not exist: {e}"),
        )
        .with_stage("auth")
    })?;
    if sym.file_type().is_symlink() || !sym.file_type().is_dir() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "--app must be a real application bundle directory (not a symlink): {app_path}"
            ),
        )
        .with_stage("auth"));
    }
    let canonical = fs::canonicalize(p).map_err(|e| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("cannot canonicalize application bundle {app_path}: {e}"),
        )
        .with_stage("auth")
    })?;
    let canonical_str = canonical.to_string_lossy().into_owned();

    // Try native macOS Security.framework inspection first (enforcing `expected.security_requirement()`).
    let native_err = match inspect_native_app_bundle(&canonical, &canonical_str, expected) {
        Ok(inspected) => return Ok(inspected),
        Err(err) => err,
    };

    #[cfg(feature = "test-support")]
    if paths.test_mode {
        let policy_path = paths.state_dir.join("test_origin_policy.json");
        if let Ok(raw) = fs::read_to_string(&policy_path) {
            if let Ok(policy) = serde_json::from_str::<TestOriginPolicy>(&raw) {
                if policy.allow_mock_bundles {
                    let marker_path = canonical.join("Contents/patmat-mock-bundle.json");
                    let raw_meta = fs::read_to_string(&marker_path).map_err(|_| {
                        PatmatError::new(
                            ErrorCode::AuthDenied,
                            format!(
                                "application bundle {canonical_str} failed signature verification"
                            ),
                        )
                        .with_stage("auth")
                    })?;
                    let meta: Value = serde_json::from_str(&raw_meta).map_err(|e| {
                        PatmatError::new(
                            ErrorCode::AuthDenied,
                            format!("invalid mock bundle metadata: {e}"),
                        )
                        .with_stage("auth")
                    })?;
                    let bundle_id = meta
                        .get("bundle_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let signing_id = meta
                        .get("signing_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .or_else(|| bundle_id.clone());
                    let team_id = meta
                        .get("team_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let signing_policy = match meta.get("signing_policy") {
                        None | Some(Value::Null) => SigningPolicy::AppleGenericDeveloperId,
                        Some(v) => serde_json::from_value::<SigningPolicy>(v.clone())
                            .unwrap_or(SigningPolicy::Unknown),
                    };
                    let signature_valid = meta
                        .get("signature_valid")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let cdhash = meta
                        .get("cdhash")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let req = meta
                        .get("designated_requirement")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            PatmatError::new(
                                ErrorCode::AuthDenied,
                                "mock bundle missing designated_requirement",
                            )
                            .with_stage("auth")
                        })?;
                    return Ok(InspectedBundle {
                        canonical_app_path: canonical,
                        bundle_id,
                        signing_id,
                        team_id,
                        signing_policy,
                        designated_requirement: req.to_string(),
                        signature_valid,
                        cdhash,
                        test_mode_mock: true,
                    });
                }
            }
        }
    }

    Err(native_err)
}

#[cfg(target_os = "macos")]
fn inspect_native_app_bundle(
    canonical: &Path,
    canonical_path: &str,
    expected: &ExpectedIdentity,
) -> Result<InspectedBundle, PatmatError> {
    let Some(policy_req_str) = expected.security_requirement() else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "refusing untrusted expected signing policy {} for {canonical_path}",
                expected.signing_policy.as_str()
            ),
        )
        .with_stage("auth"));
    };
    let c_path = CString::new(canonical_path).map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            "application path contains NUL byte",
        )
        .with_stage("auth")
    })?;
    let c_policy = CString::new(policy_req_str).map_err(|_| {
        PatmatError::new(
            ErrorCode::InternalError,
            "expected policy requirement contains NUL byte",
        )
        .with_stage("auth")
    })?;
    let mut req_buf = [0 as libc::c_char; 4096];
    let mut bid_buf = [0 as libc::c_char; 512];
    let mut sid_buf = [0 as libc::c_char; 512];
    let mut team_buf = [0 as libc::c_char; 128];
    let mut cdhash_buf = [0 as libc::c_char; 128];
    let mut flags: u32 = 0;
    let mut err_buf = [0 as libc::c_char; 512];
    let rc = unsafe {
        patmat_sec_inspect_app_bundle(
            c_path.as_ptr(),
            c_policy.as_ptr(),
            req_buf.as_mut_ptr(),
            req_buf.len(),
            bid_buf.as_mut_ptr(),
            bid_buf.len(),
            sid_buf.as_mut_ptr(),
            sid_buf.len(),
            team_buf.as_mut_ptr(),
            team_buf.len(),
            cdhash_buf.as_mut_ptr(),
            cdhash_buf.len(),
            &raw mut flags,
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if rc != 0 {
        let detail = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "application bundle signature verification failed for {canonical_path}: {detail}"
            ),
        )
        .with_stage("auth"));
    }
    let req = unsafe { CStr::from_ptr(req_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let bid = unsafe { CStr::from_ptr(bid_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let sid = unsafe { CStr::from_ptr(sid_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let team = unsafe { CStr::from_ptr(team_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let cdhash = unsafe { CStr::from_ptr(cdhash_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    if req.is_empty() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("application bundle {canonical_path} has no designated requirement"),
        )
        .with_stage("auth"));
    }
    let signing_policy = if (flags & SEC_CODE_SIGNATURE_ADHOC) != 0 {
        SigningPolicy::Adhoc
    } else if !team.is_empty() {
        // Security.framework already validated `policy_req_str` above.
        expected.signing_policy
    } else {
        SigningPolicy::Unknown
    };
    Ok(InspectedBundle {
        canonical_app_path: canonical.to_path_buf(),
        bundle_id: if bid.is_empty() { None } else { Some(bid) },
        signing_id: if sid.is_empty() { None } else { Some(sid) },
        team_id: if team.is_empty() { None } else { Some(team) },
        signing_policy,
        designated_requirement: req,
        signature_valid: true,
        cdhash: if cdhash.is_empty() {
            None
        } else {
            Some(cdhash)
        },
        test_mode_mock: false,
    })
}

#[cfg(not(target_os = "macos"))]
fn inspect_native_app_bundle(
    _canonical: &Path,
    canonical_path: &str,
    _expected: &ExpectedIdentity,
) -> Result<InspectedBundle, PatmatError> {
    Err(PatmatError::new(
        ErrorCode::AuthDenied,
        format!("desktop bundle verification is not supported on this platform ({canonical_path})"),
    )
    .with_stage("auth"))
}

/// Detailed result of verifying a desktop MCP peer's paired origin & launch chain (Issue #35).
#[derive(Clone, Debug)]
pub struct VerifiedDesktopOrigin {
    pub origin_record: OriginRequirementRecord,
    #[allow(dead_code)]
    pub verified_role: String,
    pub provenance_ambiguous: bool,
    pub ambiguity_reason: Option<String>,
}

/// Verify that the connected desktop MCP peer PID has a complete, uncorrupted launch chain
/// anchored in the paired signed desktop application and approved by its [`DesktopProfile`]
/// (rulings Q22, P0-A, P0-B, Phase 3 #35), returning the parsed origin record and provenance
/// ambiguity metadata.
pub fn verify_desktop_peer_origin_detailed(
    #[allow(unused_variables)] paths: &RuntimePaths,
    client_id: &str,
    peer_pid: Option<u32>,
    origin_json: &str,
) -> Result<VerifiedDesktopOrigin, PatmatError> {
    let Some(profile) = profile_for_client(client_id) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("unknown management desktop client: {client_id}"),
        )
        .with_stage("auth"));
    };

    // P0-A: Strictly require a v2 product-bound origin record matching `profile.expected_identity()`.
    let req_rec = verify_stored_origin_record(profile, origin_json)?;

    #[cfg(feature = "test-support")]
    if paths.test_mode && req_rec.test_mode_mock {
        let policy_path = paths.state_dir.join("test_origin_policy.json");
        let raw = fs::read_to_string(&policy_path).map_err(|_| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "desktop origin verification failed for {client_id} (no test origin policy)"
                ),
            )
            .with_stage("auth")
        })?;
        let policy: TestOriginPolicy = serde_json::from_str(&raw).map_err(|e| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("invalid test origin policy: {e}"),
            )
            .with_stage("auth")
        })?;

        // When a synthetic `VerifiedChain` fixture is configured for this client (or default),
        // ALWAYS execute the full production provenance + `DesktopProfile::evaluate_origin` pipeline
        // bound strictly to this Daemon's own verified `patmat-rs` executable & live code identity.
        if let Some(chain) = policy
            .chains
            .get(client_id)
            .or(policy.default_chain.as_ref())
        {
            let trusted_peer = resolve_trusted_patmat_identity()?;
            let mut outcome = evaluate_origin_detailed(profile, &req_rec, chain, &trusted_peer)?;
            if !outcome.provenance_ambiguous
                && policy
                    .ambiguous_clients
                    .iter()
                    .any(|c| c == "*" || c == client_id)
            {
                outcome.provenance_ambiguous = true;
                outcome.ambiguity_reason = policy.ambiguous_reason.clone().or_else(|| {
                    Some(format!(
                        "desktop origin for {client_id} has provenance ambiguity requiring local confirmation"
                    ))
                });
            }
            return Ok(VerifiedDesktopOrigin {
                origin_record: req_rec,
                verified_role: outcome.verified_role,
                provenance_ambiguous: outcome.provenance_ambiguous,
                ambiguity_reason: outcome.ambiguity_reason,
            });
        }

        if policy
            .allowed_clients
            .iter()
            .any(|c| c == "*" || c == client_id)
        {
            let policy_ambig = policy
                .ambiguous_clients
                .iter()
                .any(|c| c == "*" || c == client_id);
            let default_ambig = client_id == "deepseek-desktop";
            let provenance_ambiguous = policy_ambig || default_ambig;
            let ambiguity_reason = if provenance_ambiguous {
                policy.ambiguous_reason.clone().or_else(|| {
                    Some(format!(
                        "{client_id} verified launch chain has provenance ambiguity requiring independent local confirmation for sensitive Phase 3 operations"
                    ))
                })
            } else {
                None
            };
            return Ok(VerifiedDesktopOrigin {
                origin_record: req_rec,
                verified_role: "mock_allowed".to_string(),
                provenance_ambiguous,
                ambiguity_reason,
            });
        }
        let reason = policy
            .deny_reason
            .unwrap_or_else(|| format!("unverified desktop launcher origin for {client_id}"));
        return Err(PatmatError::new(ErrorCode::AuthDenied, reason).with_stage("auth"));
    }

    if req_rec.test_mode_mock {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "mock origin record is rejected outside test mode",
        )
        .with_stage("auth"));
    }

    let Some(pid) = peer_pid else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot verify desktop origin for {client_id}: missing kernel peer PID"),
        )
        .with_stage("auth"));
    };

    let trusted_peer = resolve_trusted_patmat_identity()?;
    let chain = collect_native_verified_chain_with_trusted_identity(
        pid as i32,
        client_id,
        &req_rec,
        &trusted_peer,
    )?;
    let outcome = evaluate_origin_detailed(profile, &req_rec, &chain, &trusted_peer)?;
    Ok(VerifiedDesktopOrigin {
        origin_record: req_rec,
        verified_role: outcome.verified_role,
        provenance_ambiguous: outcome.provenance_ambiguous,
        ambiguity_reason: outcome.ambiguity_reason,
    })
}

/// Verify that the connected desktop MCP peer PID has a complete, uncorrupted launch chain
/// anchored in the paired signed desktop application and approved by its [`DesktopProfile`]
/// (rulings Q22, P0-A, P0-B).
#[allow(dead_code)]
pub fn verify_desktop_peer_origin(
    paths: &RuntimePaths,
    client_id: &str,
    peer_pid: Option<u32>,
    origin_json: &str,
) -> Result<(), PatmatError> {
    verify_desktop_peer_origin_detailed(paths, client_id, peer_pid, origin_json).map(|_| ())
}

/// Return the direct enclosing `.app` bundle directory when `canonical_exe` has the canonical
/// macOS bundle layout `<Bundle>.app/Contents/MacOS/<Executable>`. Returns `None` for standalone
/// Mach-O helpers outside `Contents/MacOS` (e.g. `Contents/Resources/bin/language_server`).
#[cfg(any(target_os = "macos", all(test, unix)))]
fn enclosing_app_bundle_for_executable(canonical_exe: &Path) -> Option<PathBuf> {
    let macos_dir = canonical_exe.parent()?;
    if macos_dir.file_name()?.to_str()? != "MacOS" {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()?.to_str()? != "Contents" {
        return None;
    }
    let bundle_dir = contents_dir.parent()?;
    if bundle_dir.extension()?.to_str()? != "app" {
        return None;
    }
    Some(bundle_dir.to_path_buf())
}

#[cfg(target_os = "macos")]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable pointer to a byte within the slice.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

#[cfg(target_os = "macos")]
fn zeroize_strings(strings: &mut [String]) {
    for s in strings.iter_mut() {
        // SAFETY: Writing all 0x00 bytes preserves valid UTF-8.
        let bytes = unsafe { s.as_bytes_mut() };
        zeroize_bytes(bytes);
        s.clear();
    }
}

#[cfg(target_os = "macos")]
fn read_native_process_argv(pid: i32) -> Option<Vec<String>> {
    const MAX_ARGV_BUF: usize = 64 * 1024;
    let mut raw_buf = vec![0u8; MAX_ARGV_BUF];
    let mut out_len: usize = 0;
    let mut out_argc: u32 = 0;

    let rc = unsafe {
        patmat_proc_read_argv(
            pid,
            raw_buf.as_mut_ptr() as *mut libc::c_char,
            raw_buf.len(),
            &raw mut out_len,
            &raw mut out_argc,
        )
    };
    if rc != 0 || out_argc == 0 || out_len == 0 || out_len > raw_buf.len() {
        zeroize_bytes(&mut raw_buf);
        return None;
    }

    let mut args = Vec::with_capacity(out_argc as usize);
    let mut pos = 0usize;
    for _ in 0..out_argc {
        if pos >= out_len {
            zeroize_bytes(&mut raw_buf);
            zeroize_strings(&mut args);
            return None;
        }
        let Some(rel_nul) = raw_buf[pos..out_len].iter().position(|&b| b == 0) else {
            zeroize_bytes(&mut raw_buf);
            zeroize_strings(&mut args);
            return None;
        };
        let s = match std::str::from_utf8(&raw_buf[pos..pos + rel_nul]) {
            Ok(valid) => valid.to_string(),
            Err(_) => {
                zeroize_bytes(&mut raw_buf);
                zeroize_strings(&mut args);
                return None;
            }
        };
        args.push(s);
        pos += rel_nul + 1;
    }

    zeroize_bytes(&mut raw_buf);
    if args.len() != out_argc as usize {
        zeroize_strings(&mut args);
        return None;
    }
    Some(args)
}

#[cfg(target_os = "macos")]
fn verify_enclosing_bundle_matches_running(
    bundle_dir: &Path,
    running_bid: &str,
    running_sid: &str,
    running_team: &str,
    running_cdhash: &str,
) -> Option<String> {
    if running_sid.is_empty() || running_team.is_empty() || running_cdhash.is_empty() {
        return None;
    }
    let c_path = CString::new(bundle_dir.to_string_lossy().as_bytes()).ok()?;
    let mut bid_buf = [0 as libc::c_char; 512];
    let mut sid_buf = [0 as libc::c_char; 512];
    let mut team_buf = [0 as libc::c_char; 128];
    let mut cdhash_buf = [0 as libc::c_char; 128];
    let mut flags: u32 = 0;
    let mut err_buf = [0 as libc::c_char; 256];

    let rc = unsafe {
        patmat_sec_verify_static_bundle(
            c_path.as_ptr(),
            bid_buf.as_mut_ptr(),
            bid_buf.len(),
            sid_buf.as_mut_ptr(),
            sid_buf.len(),
            team_buf.as_mut_ptr(),
            team_buf.len(),
            cdhash_buf.as_mut_ptr(),
            cdhash_buf.len(),
            &raw mut flags,
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if rc != 0 || (flags & SEC_CODE_SIGNATURE_ADHOC) != 0 {
        return None;
    }

    let disk_bid = unsafe { CStr::from_ptr(bid_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let disk_sid = unsafe { CStr::from_ptr(sid_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let disk_team = unsafe { CStr::from_ptr(team_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let disk_cdhash = unsafe { CStr::from_ptr(cdhash_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();

    if disk_bid.is_empty()
        || disk_sid != running_sid
        || disk_team != running_team
        || disk_cdhash != running_cdhash
    {
        return None;
    }
    if !running_bid.is_empty() && running_bid != disk_bid {
        return None;
    }
    Some(disk_bid)
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn bare_executable_static_matches_running(
    disk_bid: &str,
    disk_sid: &str,
    disk_team: &str,
    disk_cdhash: &str,
    disk_flags: u32,
    running_bid: &str,
    running_sid: &str,
    running_team: &str,
    running_cdhash: &str,
) -> bool {
    if (disk_flags & SEC_CODE_SIGNATURE_ADHOC) != 0 {
        return false;
    }
    if running_sid.is_empty()
        || running_team.is_empty()
        || running_cdhash.is_empty()
        || disk_cdhash.is_empty()
    {
        return false;
    }
    if disk_sid != running_sid || disk_team != running_team || disk_cdhash != running_cdhash {
        return false;
    }
    // Bare Mach-O helpers (e.g. `Contents/Helpers/disclaimer`, `Contents/Resources/bin/language_server`)
    // do not have a bound Info.plist (`disk_bid == ""`). Never require a non-empty `CFBundleIdentifier`
    // and never alias `signing_id` as `bundle_id`; require strict equality between running and on-disk.
    if running_bid != disk_bid {
        return false;
    }
    true
}

#[cfg(target_os = "macos")]
fn verify_bare_executable_matches_running(
    canonical_exe: &Path,
    running_bid: &str,
    running_sid: &str,
    running_team: &str,
    running_cdhash: &str,
) -> bool {
    if running_sid.is_empty() || running_team.is_empty() || running_cdhash.is_empty() {
        return false;
    }
    let Ok(c_path) = CString::new(canonical_exe.to_string_lossy().as_bytes()) else {
        return false;
    };
    let mut bid_buf = [0 as libc::c_char; 512];
    let mut sid_buf = [0 as libc::c_char; 512];
    let mut team_buf = [0 as libc::c_char; 128];
    let mut cdhash_buf = [0 as libc::c_char; 128];
    let mut flags: u32 = 0;
    let mut err_buf = [0 as libc::c_char; 256];

    let rc = unsafe {
        patmat_sec_verify_static_executable(
            c_path.as_ptr(),
            bid_buf.as_mut_ptr(),
            bid_buf.len(),
            sid_buf.as_mut_ptr(),
            sid_buf.len(),
            team_buf.as_mut_ptr(),
            team_buf.len(),
            cdhash_buf.as_mut_ptr(),
            cdhash_buf.len(),
            &raw mut flags,
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if rc != 0 {
        return false;
    }

    let disk_bid = unsafe { CStr::from_ptr(bid_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let disk_sid = unsafe { CStr::from_ptr(sid_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let disk_team = unsafe { CStr::from_ptr(team_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let disk_cdhash = unsafe { CStr::from_ptr(cdhash_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();

    bare_executable_static_matches_running(
        &disk_bid,
        &disk_sid,
        &disk_team,
        &disk_cdhash,
        flags,
        running_bid,
        running_sid,
        running_team,
        running_cdhash,
    )
}

#[cfg(target_os = "macos")]
fn inspect_native_process_node(
    pid: i32,
    paired_bundle: &Path,
    c_req: &CString,
    peer_argv_ctx: Option<&PeerArgvContext<'_>>,
) -> Option<VerifiedProcessNode> {
    let (start_before, ppid_before) = patmat_host::process::process_start_time_and_ppid(pid)?;
    if start_before == 0 {
        return None;
    }
    let raw_exe = process_executable_path(pid)?;
    let canonical_executable = fs::canonicalize(Path::new(&raw_exe)).ok()?;
    let in_paired_bundle = path_within_bundle(&canonical_executable, paired_bundle);

    let mut valid_out: i32 = 0;
    let mut matches_req_out: i32 = 0;
    let mut apple_dev_id_out: i32 = 0;
    let mut bid_buf = [0 as libc::c_char; 512];
    let mut sid_buf = [0 as libc::c_char; 512];
    let mut team_buf = [0 as libc::c_char; 128];
    let mut cdhash_buf = [0 as libc::c_char; 128];
    let mut flags: u32 = 0;
    let mut err_buf = [0 as libc::c_char; 256];

    let rc = unsafe {
        patmat_sec_inspect_pid(
            pid,
            c_req.as_ptr(),
            &raw mut valid_out,
            &raw mut matches_req_out,
            &raw mut apple_dev_id_out,
            bid_buf.as_mut_ptr(),
            bid_buf.len(),
            sid_buf.as_mut_ptr(),
            sid_buf.len(),
            team_buf.as_mut_ptr(),
            team_buf.len(),
            cdhash_buf.as_mut_ptr(),
            cdhash_buf.len(),
            &raw mut flags,
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };

    // Read bounded argv via Darwin `KERN_PROCARGS2` ONLY for in-bundle processes, immediately
    // classify into a redacted `ProcessArgvRole`, and zeroize/drop raw argv immediately after.
    let argv_role: Option<ProcessArgvRole> = if in_paired_bundle {
        read_native_process_argv(pid).and_then(|mut argv| {
            let role = {
                let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                classify_process_argv_with_context(&canonical_executable, &refs, peer_argv_ctx)
            };
            zeroize_strings(&mut argv);
            role
        })
    } else {
        None
    };

    let mut signature = if rc != 0 {
        VerifiedCodeSignature {
            valid: false,
            bundle_id: None,
            signing_id: None,
            team_id: None,
            signing_policy: SigningPolicy::Unsigned,
            cdhash: None,
            matches_paired_requirement: false,
        }
    } else {
        let bid = unsafe { CStr::from_ptr(bid_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let sid = unsafe { CStr::from_ptr(sid_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let team = unsafe { CStr::from_ptr(team_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let cdhash = unsafe { CStr::from_ptr(cdhash_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let signing_policy = if (flags & SEC_CODE_SIGNATURE_ADHOC) != 0 {
            SigningPolicy::Adhoc
        } else if valid_out != 0 && apple_dev_id_out != 0 && !team.is_empty() {
            SigningPolicy::AppleGenericDeveloperId
        } else {
            SigningPolicy::Unknown
        };
        VerifiedCodeSignature {
            valid: valid_out != 0,
            bundle_id: if bid.is_empty() { None } else { Some(bid) },
            signing_id: if sid.is_empty() { None } else { Some(sid) },
            team_id: if team.is_empty() { None } else { Some(team) },
            signing_policy,
            cdhash: if cdhash.is_empty() {
                None
            } else {
                Some(cdhash)
            },
            matches_paired_requirement: valid_out != 0 && matches_req_out != 0,
        }
    };

    // For processes executing from `<Bundle>.app/Contents/MacOS/<Exe>` inside the paired bundle
    // (main app, Aperitif helper, CodexCLI.app), verify the static on-disk `.app` bundle and
    // confirm its signing_id, team_id, cdhash, and sealed CFBundleIdentifier match the running PID.
    // For bare Mach-O helpers outside `Contents/MacOS/` (e.g. `Contents/Helpers/disclaimer`,
    // `Contents/Resources/bin/language_server`), verify on-disk static Developer ID validity and
    // CDHash/signing_id/team_id consistency without requiring `CFBundleIdentifier` or aliasing it.
    if in_paired_bundle && signature.valid {
        if let Some(enclosing_bundle) = enclosing_app_bundle_for_executable(&canonical_executable) {
            let verified_bid = verify_enclosing_bundle_matches_running(
                &enclosing_bundle,
                signature.bundle_id.as_deref().unwrap_or(""),
                signature.signing_id.as_deref().unwrap_or(""),
                signature.team_id.as_deref().unwrap_or(""),
                signature.cdhash.as_deref().unwrap_or(""),
            );
            match verified_bid {
                Some(bid) => {
                    signature.bundle_id = Some(bid);
                }
                None => {
                    signature.valid = false;
                    signature.signing_policy = SigningPolicy::Unknown;
                    signature.matches_paired_requirement = false;
                }
            }
        } else if !verify_bare_executable_matches_running(
            &canonical_executable,
            signature.bundle_id.as_deref().unwrap_or(""),
            signature.signing_id.as_deref().unwrap_or(""),
            signature.team_id.as_deref().unwrap_or(""),
            signature.cdhash.as_deref().unwrap_or(""),
        ) {
            signature.valid = false;
            signature.signing_policy = SigningPolicy::Unknown;
            signature.matches_paired_requirement = false;
        }
    }

    // Re-check kernel start time, ppid, AND executable path AFTER all signature, static
    // bundle/executable, and KERN_PROCARGS2 checks to detect PID reuse or `execve` races.
    let (start_after, ppid_after) = patmat_host::process::process_start_time_and_ppid(pid)?;
    if start_after != start_before || ppid_after != ppid_before {
        return None;
    }
    let raw_exe_after = process_executable_path(pid)?;
    let canonical_after = fs::canonicalize(Path::new(&raw_exe_after)).ok()?;
    if canonical_after != canonical_executable {
        return None;
    }

    Some(VerifiedProcessNode {
        pid,
        ppid: ppid_before,
        start_time_us: start_before,
        canonical_executable,
        in_paired_bundle,
        signature,
        argv_role,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SelfExecutableSnapshot {
    canonical_executable: PathBuf,
    #[cfg(not(windows))]
    dev: u64,
    #[cfg(not(windows))]
    ino: u64,
    #[cfg(windows)]
    identity: patmat_core::windows_file_identity::WindowsFileIdentity,
}

fn capture_self_executable_snapshot() -> Result<SelfExecutableSnapshot, PatmatError> {
    #[cfg(target_os = "macos")]
    let raw_exe = {
        let pid = std::process::id() as i32;
        process_executable_path(pid)
            .map(PathBuf::from)
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    "cannot resolve daemon executable path via kernel proc_pidpath",
                )
                .with_stage("auth")
            })?
    };
    #[cfg(not(target_os = "macos"))]
    let raw_exe = std::env::current_exe().map_err(|e| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot resolve daemon executable path: {e}"),
        )
        .with_stage("auth")
    })?;

    let canonical_executable = fs::canonicalize(&raw_exe).map_err(|e| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "cannot canonicalize daemon executable path {}: {e}",
                raw_exe.display()
            ),
        )
        .with_stage("auth")
    })?;
    if !canonical_executable.is_absolute()
        || canonical_executable.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
        || canonical_executable.file_name().is_none()
        || is_forbidden_origin_basename(&canonical_executable).is_some()
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "resolved daemon executable path is not a valid trusted patmat-rs binary",
        )
        .with_stage("auth"));
    }
    #[cfg(not(windows))]
    {
        let meta = fs::symlink_metadata(&canonical_executable).map_err(|e| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("cannot inspect daemon executable metadata: {e}"),
            )
            .with_stage("auth")
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "daemon executable is not a regular file",
            )
            .with_stage("auth"));
        }
        let (dev, ino) = file_identity(&meta);
        Ok(SelfExecutableSnapshot {
            canonical_executable,
            dev,
            ino,
        })
    }
    #[cfg(windows)]
    {
        let inspected = patmat_core::windows_file_identity::inspect_regular_file_identity(
            &canonical_executable,
        )
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("cannot verify daemon executable identity: {e}"),
            )
            .with_stage("auth")
        })?;
        Ok(SelfExecutableSnapshot {
            canonical_executable,
            identity: inspected.identity,
        })
    }
}

#[cfg(target_os = "macos")]
fn verify_live_code_identity(
    pid: i32,
    canonical_exe: &Path,
    expected_cdhash: Option<&str>,
) -> Result<String, PatmatError> {
    let c_exe = CString::new(canonical_exe.to_string_lossy().as_bytes()).map_err(|_| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            "canonical executable path contains NUL byte",
        )
        .with_stage("auth")
    })?;
    let c_expected = match expected_cdhash {
        Some(h) => Some(CString::new(h).map_err(|_| {
            PatmatError::new(ErrorCode::AuthDenied, "expected cdhash contains NUL byte")
                .with_stage("auth")
        })?),
        None => None,
    };
    let mut cdhash_buf = [0 as libc::c_char; 128];
    let mut sid_buf = [0 as libc::c_char; 512];
    let mut team_buf = [0 as libc::c_char; 128];
    let mut flags: u32 = 0;
    let mut err_buf = [0 as libc::c_char; 512];

    let rc = unsafe {
        patmat_sec_inspect_live_code(
            pid,
            c_exe.as_ptr(),
            c_expected.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            cdhash_buf.as_mut_ptr(),
            cdhash_buf.len(),
            sid_buf.as_mut_ptr(),
            sid_buf.len(),
            team_buf.as_mut_ptr(),
            team_buf.len(),
            &raw mut flags,
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if rc != 0 {
        let detail = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("live code identity verification failed for pid {pid}: {detail}"),
        )
        .with_stage("auth"));
    }
    let cdhash = unsafe { CStr::from_ptr(cdhash_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    if !is_valid_cdhash_hex(&cdhash) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("live code identity verification returned invalid cdhash for pid {pid}"),
        )
        .with_stage("auth"));
    }
    Ok(cdhash)
}

fn ensure_trusted_identity_stable(
    before: &SelfExecutableSnapshot,
    after: &SelfExecutableSnapshot,
    cdhash_before: Option<&str>,
    cdhash_after: Option<&str>,
) -> Result<(), PatmatError> {
    if before != after || cdhash_before != cdhash_after {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "daemon executable identity changed mid-verification",
        )
        .with_stage("auth"));
    }
    Ok(())
}

/// Resolve and verify the Daemon's own trusted `patmat-rs` executable identity (F4, F5).
///
/// Sourced strictly from the Daemon's own running binary (NEVER client-supplied):
/// - Captures canonical path + `(dev, ino)` before and after verification so any mid-check
///   replacement/rename fails closed.
/// - On macOS, verifies live dynamic `SecCode` + backing static code + on-disk canonical Mach-O
///   CDHash consistency via `Security.framework`, failing closed if unavailable or altered.
pub fn resolve_trusted_patmat_identity() -> Result<TrustedPatmatIdentity, PatmatError> {
    let before = capture_self_executable_snapshot()?;

    #[cfg(target_os = "macos")]
    let code_cdhash = {
        let self_pid = std::process::id() as i32;
        let cdhash_before =
            verify_live_code_identity(self_pid, &before.canonical_executable, None)?;
        let after = capture_self_executable_snapshot()?;
        let cdhash_after =
            verify_live_code_identity(self_pid, &after.canonical_executable, Some(&cdhash_before))?;
        ensure_trusted_identity_stable(&before, &after, Some(&cdhash_before), Some(&cdhash_after))?;
        Some(cdhash_before)
    };

    #[cfg(not(target_os = "macos"))]
    let code_cdhash = {
        let after = capture_self_executable_snapshot()?;
        ensure_trusted_identity_stable(&before, &after, None, None)?;
        None
    };

    Ok(TrustedPatmatIdentity {
        canonical_executable: before.canonical_executable,
        code_cdhash,
    })
}

#[cfg(target_os = "macos")]
fn collect_native_verified_chain_with_trusted_identity(
    peer_pid: i32,
    client_id: &str,
    req_rec: &OriginRequirementRecord,
    trusted: &TrustedPatmatIdentity,
) -> Result<VerifiedChain, PatmatError> {
    let c_req = CString::new(req_rec.designated_requirement.as_str()).map_err(|_| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            "invalid designated requirement string",
        )
        .with_stage("auth")
    })?;
    let paired_bundle = PathBuf::from(&req_rec.app_path);

    let Some(mut peer) = inspect_native_process_node(peer_pid, &paired_bundle, &c_req, None) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot verify desktop IPC peer process {peer_pid} for {client_id}"),
        )
        .with_stage("auth"));
    };

    // F4: Immediately enforce canonical executable + live running code identity (CDHash) on the
    // direct IPC peer against the Daemon's own verified `patmat-rs` binary BEFORE walking parents.
    if peer.canonical_executable != trusted.canonical_executable {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "desktop IPC peer pid {peer_pid} for {client_id} does not match trusted patmat-rs executable"
            ),
        )
        .with_stage("auth"));
    }
    let expected_cdhash = trusted.code_cdhash.as_deref().ok_or_else(|| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            format!("missing trusted daemon code identity digest for {client_id}"),
        )
        .with_stage("auth")
    })?;
    let peer_live_cdhash =
        verify_live_code_identity(peer_pid, &peer.canonical_executable, Some(expected_cdhash))?;
    if !peer.signature.valid || peer.signature.cdhash.as_deref() != Some(peer_live_cdhash.as_str())
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "desktop IPC peer pid {peer_pid} for {client_id} failed live code identity consistency check"
            ),
        )
        .with_stage("auth"));
    }
    peer.signature.cdhash = Some(peer_live_cdhash);

    let mut intermediates = Vec::new();
    let mut anchor = None;
    let mut truncated = false;
    let mut visited = HashSet::new();
    visited.insert(peer.pid);

    let mut cur_ppid = peer.ppid;
    let mut child_start_us = peer.start_time_us;

    for _ in 0..16 {
        if cur_ppid <= 1 || !visited.insert(cur_ppid) {
            truncated = true;
            break;
        }
        // Only the direct parent of the kernel IPC peer receives `PeerArgvContext` (binding
        // wrapper helpers like `Contents/Helpers/disclaimer` directly to the verified peer).
        let direct_peer_ctx = if intermediates.is_empty() {
            Some(PeerArgvContext {
                canonical_peer_executable: &peer.canonical_executable,
                trusted_patmat_executable: &trusted.canonical_executable,
            })
        } else {
            None
        };
        let Some(parent) =
            inspect_native_process_node(cur_ppid, &paired_bundle, &c_req, direct_peer_ctx.as_ref())
        else {
            truncated = true;
            break;
        };
        // Reject PID reuse / process replacement immediately if parent started after child.
        if parent.start_time_us > child_start_us {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "desktop launch chain for {client_id} detected process start-time inversion (possible PID reuse)"
                ),
            )
            .with_stage("auth"));
        }
        if parent.signature.valid
            && parent.signature.matches_paired_requirement
            && parent.in_paired_bundle
        {
            anchor = Some(parent);
            break;
        }
        cur_ppid = parent.ppid;
        child_start_us = parent.start_time_us;
        intermediates.push(parent);
    }

    if anchor.is_none() {
        truncated = true;
    }

    // Re-verify peer process identity (start_time, ppid, canonical executable, AND live CDHash)
    // plus Daemon's own trusted identity after completing the ancestor walk so any mid-check
    // `execve` / binary swap fails closed.
    let Some((peer_start_after, peer_ppid_after)) =
        patmat_host::process::process_start_time_and_ppid(peer_pid)
    else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("desktop IPC peer process {peer_pid} exited during origin verification"),
        )
        .with_stage("auth"));
    };
    let Some(peer_exe_after) =
        process_executable_path(peer_pid).and_then(|p| fs::canonicalize(Path::new(&p)).ok())
    else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot re-verify desktop IPC peer executable for pid {peer_pid}"),
        )
        .with_stage("auth"));
    };
    if peer_start_after != peer.start_time_us
        || peer_ppid_after != peer.ppid
        || peer_exe_after != peer.canonical_executable
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "desktop IPC peer process {peer_pid} changed identity during origin verification"
            ),
        )
        .with_stage("auth"));
    }
    let _ = verify_live_code_identity(peer_pid, &peer_exe_after, Some(expected_cdhash))?;
    let trusted_after = resolve_trusted_patmat_identity()?;
    if &trusted_after != trusted {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "daemon executable identity changed during desktop origin verification for {client_id}"
            ),
        )
        .with_stage("auth"));
    }

    Ok(VerifiedChain {
        paired_app_path: paired_bundle,
        paired_bundle_id: req_rec.bundle_id.clone(),
        paired_team_id: req_rec.team_id.clone(),
        peer,
        intermediates,
        anchor,
        truncated,
    })
}

#[cfg(not(target_os = "macos"))]
fn collect_native_verified_chain_with_trusted_identity(
    _peer_pid: i32,
    client_id: &str,
    _req_rec: &OriginRequirementRecord,
    _trusted: &TrustedPatmatIdentity,
) -> Result<VerifiedChain, PatmatError> {
    Err(PatmatError::new(
        ErrorCode::AuthDenied,
        format!("desktop origin verification is not supported on this platform for {client_id}"),
    )
    .with_stage("auth"))
}

/// Build AND validate the per-desktop registration snippet & restart instructions returned by
/// `manage pair` (rulings Q22, F5; NEVER includes any credential or token!), delegating to the
/// product's [`patmat::desktop::DesktopProfile`] using the Daemon's verified canonical `patmat-rs`
/// binary path.
pub fn build_registration_guidance(
    client_id: &str,
    trusted_executable: &Path,
) -> Result<(String, String), PatmatError> {
    let Some(profile) = profile_for_client(client_id) else {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("unknown desktop client {client_id}"),
        )
        .with_stage("auth"));
    };
    let plan = profile.registration(trusted_executable);
    validate_registration_plan(&plan).map_err(|reason| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("invalid registration plan for {client_id}: {reason}"),
        )
        .with_stage("auth")
    })?;
    if Path::new(&plan.command) != trusted_executable {
        return Err(PatmatError::new(
            ErrorCode::InternalError,
            format!(
                "registration command for {client_id} diverged from verified patmat-rs executable"
            ),
        )
        .with_stage("auth"));
    }
    Ok((plan.snippet, plan.reload_instructions))
}

// ---------------------------------------------------------------------------
// Desktop Management MCP Client Helpers (`patmat mcp --manage --client <id>`)
// ---------------------------------------------------------------------------

fn effective_desktop_keepalive_interval(
    #[allow(unused_variables)] paths: &RuntimePaths,
) -> Duration {
    #[cfg(feature = "test-support")]
    if paths.test_mode {
        let cfg_path = paths.state_dir.join("test_ipc_config.json");
        if let Ok(raw) = fs::read_to_string(&cfg_path) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(ms) = v.get("desktop_keepalive_ms").and_then(|x| x.as_u64()) {
                    return Duration::from_millis(ms.max(25));
                }
            }
        }
    }
    DESKTOP_KEEPALIVE_INTERVAL
}

/// Authenticated desktop management MCP session held for the lifetime of a `patmat mcp --manage`
/// server process. A lightweight background keepalive loop sends periodic `ping` frames over the
/// control socket; dropping `DesktopMcpSession` stops the loop and closes the Unix socket so the
/// daemon immediately records `management_connections.disconnected_at`.
pub struct DesktopMcpSession {
    pub client_id: String,
    pub credential: String,
    pub connection_id: String,
    pub default_conversation_id: String,
    pub management_scope: ManagementScope,
    pub provenance_ambiguous: bool,
    keepalive_stop: Arc<(Mutex<bool>, Condvar)>,
    keepalive_cancel: CancelToken,
    keepalive_thread: Option<thread::JoinHandle<()>>,
}

impl Drop for DesktopMcpSession {
    fn drop(&mut self) {
        {
            let (lock, cv) = &*self.keepalive_stop;
            let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
            *stopped = true;
            cv.notify_all();
        }
        self.keepalive_cancel.cancel();
        if let Some(handle) = self.keepalive_thread.take() {
            let _ = handle.join();
        }
    }
}

impl DesktopMcpSession {
    /// Read the per-desktop credential file, connect to the daemon with `ClientKind::ManageMcp`,
    /// verify credential + desktop origin + non-revoked state, and bind a `management_connections`
    /// row to this live IPC stream with background keepalive.
    pub fn connect(client_id: &str) -> Result<Self, PatmatError> {
        let paths = RuntimePaths::resolve()?;
        let credential = read_credential_file(&paths, client_id)?;
        let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
        let params = ManageAuthorizeParams::DesktopSession {
            client_id: client_id.to_string(),
            credential: credential.clone(),
        };
        let res: ManageAuthorizeResult = client.call("manage_authorize", &params)?;

        let keepalive_stop = Arc::new((Mutex::new(false), Condvar::new()));
        let keepalive_cancel = CancelToken::new();
        let interval = effective_desktop_keepalive_interval(&paths);

        let stop_bg = Arc::clone(&keepalive_stop);
        let cancel_bg = keepalive_cancel.clone();
        let keepalive_thread = thread::Builder::new()
            .name("desktop-keepalive".into())
            .spawn(move || {
                let (lock, cv) = &*stop_bg;
                let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if *stopped {
                        break;
                    }
                    let (guard, _) = cv
                        .wait_timeout(stopped, interval)
                        .unwrap_or_else(|e| e.into_inner());
                    stopped = guard;
                    if *stopped {
                        break;
                    }
                    drop(stopped);
                    match client.call_cancellable::<_, serde_json::Value>(
                        "ping",
                        &json!({}),
                        DESKTOP_KEEPALIVE_RPC_TIMEOUT,
                        Some(&cancel_bg),
                        || false,
                    ) {
                        CancellableCall::Ok(_) => {}
                        CancellableCall::Err(_) | CancellableCall::Cancelled => break,
                    }
                    stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
                }
            })
            .map_err(|e| {
                PatmatError::new(
                    ErrorCode::InternalError,
                    format!("failed to start desktop session keepalive thread: {e}"),
                )
                .with_stage("ipc")
            })?;

        Ok(DesktopMcpSession {
            client_id: client_id.to_string(),
            credential,
            connection_id: res.connection_id,
            default_conversation_id: res.conversation_id,
            management_scope: res.management_scope,
            provenance_ambiguous: res.provenance_ambiguous,
            keepalive_stop,
            keepalive_cancel,
            keepalive_thread: Some(keepalive_thread),
        })
    }

    /// Build a `ManagementAuth::Desktop` payload for an individual MCP tool call (per-call
    /// `client_conversation_key` is optional and never cached across calls, rulings Q23).
    pub fn auth_for_call(&self, client_conversation_key: Option<String>) -> ManagementAuth {
        ManagementAuth::Desktop {
            client_id: self.client_id.clone(),
            credential: self.credential.clone(),
            connection_id: self.connection_id.clone(),
            conversation_id: Some(self.default_conversation_id.clone()),
            client_conversation_key,
        }
    }
}

/// Verified live desktop management authorization snapshot returned by side-effect-free
/// `DesktopCheck` (Issue #35: supplies granted [`ManagementScope`] to `tools/list`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DesktopMcpAuthState {
    pub management_scope: ManagementScope,
    pub provenance_ambiguous: bool,
}

fn credential_matches_constant_time(fresh_cred: &str, session_cred: &str) -> bool {
    patmat_core::transport::constant_time_eq_bytes(fresh_cred.as_bytes(), session_cred.as_bytes())
}

/// Side-effect-free live daemon authorization re-check returning the exact [`PatmatError`] on
/// failure (`auth_denied` when the local credential file was removed/rotated/tampered or live
/// provenance failed; `credential_revoked` when the pairing/connection was upgraded, revoked, or
/// disconnected on the daemon).
pub fn desktop_mcp_check_auth_state(
    session: &DesktopMcpSession,
) -> Result<DesktopMcpAuthState, PatmatError> {
    let paths = RuntimePaths::resolve()?;
    let fresh_cred = read_credential_file(&paths, &session.client_id)?;
    if !credential_matches_constant_time(&fresh_cred, &session.credential) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "desktop client {} credential was rotated on disk; restart the desktop client to re-establish a verified session.",
                session.client_id
            ),
        )
        .with_stage("auth"));
    }
    let mut client = DaemonClient::connect_existing(&paths, ClientKind::ManageMcp)?;
    let params = ManageAuthorizeParams::DesktopCheck {
        client_id: session.client_id.clone(),
        credential: session.credential.clone(),
        connection_id: session.connection_id.clone(),
    };
    let res: ManageAuthorizeResult =
        client.call_with_timeout("manage_authorize", &params, MANAGE_ADMIN_IPC_TIMEOUT)?;
    Ok(DesktopMcpAuthState {
        management_scope: res.management_scope,
        provenance_ambiguous: res.provenance_ambiguous,
    })
}

/// Side-effect-free live daemon authorization re-check for `tools/list` on management MCP
/// (rulings Q22 L2072 & L2093, P0-B, Phase 3 #35): fails closed immediately if the credential
/// file was removed or rotated, if the client or connection was revoked/disconnected, or if
/// desktop launch-chain provenance is no longer valid — without creating a connection row or
/// waking hosts. Returns the live granted [`ManagementScope`] when authorized.
#[allow(dead_code)]
pub fn desktop_mcp_auth_state(session: &DesktopMcpSession) -> Option<DesktopMcpAuthState> {
    desktop_mcp_check_auth_state(session).ok()
}

/// Side-effect-free boolean wrapper around [`desktop_mcp_auth_state`].
#[allow(dead_code)]
pub fn desktop_mcp_is_authorized(session: &DesktopMcpSession) -> bool {
    desktop_mcp_auth_state(session).is_some()
}

pub fn call_desktop_list_agents(auth: ManagementAuth) -> Result<ListAgentsResult, PatmatError> {
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
    let params = ListAgentsParams { auth };
    client.call_with_timeout("list_agents", &params, MANAGE_WHO_IPC_TIMEOUT)
}

pub fn call_desktop_ask_agent(
    auth: ManagementAuth,
    args: AskArgs,
) -> Result<AskResult, PatmatError> {
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = AskAgentParams {
        operation_id: op_id.clone(),
        auth,
        args,
    };
    client
        .call_with_timeout("ask_agent", &params, MANAGE_ASK_IPC_TIMEOUT)
        .map_err(|err| attach_uncertain_manage_op(err, &op_id))
}

pub fn call_desktop_send_message(
    auth: ManagementAuth,
    args: SendMessageArgs,
) -> Result<AskResult, PatmatError> {
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = SendMessageParams {
        operation_id: op_id.clone(),
        auth,
        args,
    };
    client
        .call_with_timeout("send_message", &params, MANAGE_ASK_IPC_TIMEOUT)
        .map_err(|err| attach_uncertain_manage_op(err, &op_id))
}

pub fn call_desktop_start_agent(
    auth: ManagementAuth,
    args: StartAgentArgs,
) -> Result<StartAgentResult, PatmatError> {
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
    client.require_capability(capability::MANAGEMENT_START_RENAME_V1, "start_agent")?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = StartAgentParams {
        operation_id: op_id.clone(),
        auth,
        args,
    };
    client
        .call_with_timeout("start_agent", &params, MANAGE_START_IPC_TIMEOUT)
        .map_err(|err| attach_uncertain_manage_op(err, &op_id))
}

pub fn call_desktop_rename_agent(
    auth: ManagementAuth,
    args: RenameAgentArgs,
) -> Result<RenameAgentResult, PatmatError> {
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
    client.require_capability(capability::MANAGEMENT_START_RENAME_V1, "rename_agent")?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = RenameAgentParams {
        operation_id: op_id.clone(),
        auth,
        args,
    };
    client
        .call_with_timeout("rename_agent", &params, MANAGE_RENAME_IPC_TIMEOUT)
        .map_err(|err| attach_uncertain_manage_op(err, &op_id))
}

pub fn call_desktop_close_agent(
    auth: ManagementAuth,
    args: CloseAgentArgs,
) -> Result<CloseAgentResult, PatmatError> {
    if let Some(ref snap_id) = args.confirm_snapshot_id {
        if !is_id(IdKind::CloseSnapshot, snap_id.trim()) {
            return Err(PatmatError::new(
                ErrorCode::InvalidId,
                "close_agent confirm_snapshot_id must be a daemon-issued cls_<32 hex> token.",
            )
            .with_stage("input"));
        }
        if !args.force {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "close_agent confirm_snapshot_id requires force=true.",
            )
            .with_stage("input"));
        }
    }
    let clean_args = CloseAgentArgs {
        to: args.to.trim().to_string(),
        force: args.force,
        confirm_snapshot_id: args.confirm_snapshot_id.map(|s| s.trim().to_string()),
    };
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
    client.require_capability(capability::MANAGEMENT_CLOSE_AGENT_V1, "close_agent")?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = CloseAgentParams {
        operation_id: op_id.clone(),
        auth,
        args: clean_args,
    };
    client
        .call_with_timeout("close_agent", &params, MANAGE_CLOSE_IPC_TIMEOUT)
        .map_err(|err| attach_uncertain_manage_control_op(err, &op_id, "close_agent"))
}

pub fn call_desktop_list_tasks(
    auth: ManagementAuth,
    args: ListTasksArgs,
) -> Result<ListTasksResult, PatmatError> {
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
    let params = ListTasksParams { auth, args };
    client.call_with_timeout("list_tasks", &params, MANAGE_WHO_IPC_TIMEOUT)
}

pub fn call_desktop_get_result(
    auth: ManagementAuth,
    args: GetResultArgs,
    cancel: Option<&CancelToken>,
) -> CancellableCall<GetResultResult> {
    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(e) => return CancellableCall::Err(e),
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp) {
        Ok(c) => c,
        Err(e) => return CancellableCall::Err(e),
    };
    let timeout = Duration::from_secs(args.wait_seconds.saturating_add(RESULT_IPC_HEADROOM_SECS));
    let params = ManageGetResultParams { auth, args };
    client.call_cancellable("get_result", &params, timeout, cancel, || false)
}

pub fn call_desktop_peek_agent(
    auth: ManagementAuth,
    args: PeekAgentArgs,
) -> Result<PeekAgentResult, PatmatError> {
    validate_peek_lines(args.lines)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
    client.require_capability(capability::MANAGEMENT_OBSERVE_CONTROL_V1, "peek_agent")?;
    let params = PeekAgentParams { auth, args };
    client.call_with_timeout("peek_agent", &params, MANAGE_PEEK_IPC_TIMEOUT)
}

pub fn call_desktop_interrupt_agent(
    auth: ManagementAuth,
    args: InterruptAgentArgs,
    cancel: Option<&CancelToken>,
) -> CancellableCall<InterruptAgentResult> {
    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(e) => return CancellableCall::Err(e),
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp) {
        Ok(c) => c,
        Err(e) => return CancellableCall::Err(e),
    };
    if let Err(err) =
        client.require_capability(capability::MANAGEMENT_OBSERVE_CONTROL_V1, "interrupt_agent")
    {
        return CancellableCall::Err(err);
    }
    let op_id = format_id(IdKind::Operation, random_16());
    let timeout_secs = args
        .timeout_seconds
        .unwrap_or(DEFAULT_STOP_TIMEOUT_SECONDS)
        .min(MAX_STOP_TIMEOUT_SECONDS)
        .saturating_add(MANAGE_INTERRUPT_IPC_HEADROOM_SECS);
    let params = InterruptAgentParams {
        operation_id: op_id.clone(),
        auth,
        args,
    };
    match client.call_cancellable(
        "interrupt_agent",
        &params,
        Duration::from_secs(timeout_secs),
        cancel,
        || false,
    ) {
        CancellableCall::Ok(res) => CancellableCall::Ok(res),
        CancellableCall::Cancelled => CancellableCall::Cancelled,
        CancellableCall::Err(err) => CancellableCall::Err(attach_uncertain_manage_control_op(
            err,
            &op_id,
            "interrupt_agent",
        )),
    }
}

pub fn call_desktop_answer_dialog(
    auth: ManagementAuth,
    args: AnswerDialogArgs,
) -> Result<AnswerDialogResult, PatmatError> {
    if !is_id(IdKind::Prompt, args.prompt_id.trim()) {
        return Err(PatmatError::new(
            ErrorCode::InvalidId,
            "answer_dialog requires a valid daemon-issued prompt_id (prm_<32 hex>); call peek_agent first.",
        )
        .with_stage("input"));
    }
    let has_choice = !args.choice.trim().is_empty();
    let has_text = args.prompt_text.is_some();
    if has_choice == has_text {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "answer_dialog requires either a structured \"choice\" OR a prompt-bounded \"prompt_text\" (mutually exclusive).",
        )
        .with_stage("input"));
    }
    let (normalized_choice, normalized_prompt_text) = if let Some(ref raw_text) = args.prompt_text {
        let validated = patmat_core::answer::normalize_restricted_prompt_text(
            raw_text,
            patmat_core::answer::RESTRICTED_TEXT_MAX_BYTES_DEFAULT,
        )?;
        (String::new(), Some(validated))
    } else {
        (normalize_structured_choice(&args.choice)?, None)
    };
    let clean_args = AnswerDialogArgs {
        to: args.to.trim().to_string(),
        prompt_id: args.prompt_id.trim().to_string(),
        choice: normalized_choice,
        prompt_text: normalized_prompt_text,
    };
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
    client.require_capability(capability::MANAGEMENT_OBSERVE_CONTROL_V1, "answer_dialog")?;
    if clean_args.prompt_text.is_some() {
        client.require_capability(
            capability::MANAGED_ANSWER_TEXT_V1,
            "restricted text answer_dialog",
        )?;
    }
    let op_id = format_id(IdKind::Operation, random_16());
    let params = AnswerDialogParams {
        operation_id: op_id.clone(),
        auth,
        args: clean_args,
    };
    client
        .call_with_timeout("answer_dialog", &params, MANAGE_ANSWER_IPC_TIMEOUT)
        .map_err(|err| attach_uncertain_manage_control_op(err, &op_id, "answer_dialog"))
}

pub fn call_desktop_cancel_task(
    auth: ManagementAuth,
    args: CancelTaskArgs,
) -> Result<CancelTaskResult, PatmatError> {
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
    client.require_capability(capability::QUEUE_CONTROL_V1, "cancel_task")?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = ManageCancelTaskParams {
        operation_id: op_id.clone(),
        auth,
        args,
    };
    client
        .call_with_timeout("cancel_task", &params, MANAGE_ADMIN_IPC_TIMEOUT)
        .map_err(|err| attach_uncertain_manage_op(err, &op_id))
}

pub fn call_desktop_resolve_delivery(
    auth: ManagementAuth,
    args: ResolveDeliveryArgs,
) -> Result<ResolveDeliveryResult, PatmatError> {
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageMcp)?;
    client.require_capability(capability::DELIVERY_RECOVERY_V1, "resolve_delivery")?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = ManageResolveDeliveryParams {
        operation_id: op_id.clone(),
        auth,
        args,
    };
    client
        .call_with_timeout("resolve_delivery", &params, MANAGE_ADMIN_IPC_TIMEOUT)
        .map_err(|err| attach_uncertain_manage_op(err, &op_id))
}

// ---------------------------------------------------------------------------
// Explicit Management CLI (`patmat manage ...`, rulings Q21, Q22, Q23)
// ---------------------------------------------------------------------------

pub fn run_manage(args: &[String]) -> i32 {
    if args.is_empty() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat manage <who|peek|ask|send|start|interrupt|answer|rename|close|tasks|result|cancel|resolve-delivery|pair|upgrade|connections|revoke|session|desktop-plan> ...",
        )
        .normalized();
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    if matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_manage_help("manage");
        return 0;
    }

    // Q21 L1956: Explicitly reject `--yes` bypass everywhere in `patmat manage`.
    if args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--yes" || a == "-y")
    {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "management authentication cannot be bypassed with --yes",
        )
        .normalized();
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    match args[0].as_str() {
        "who" => run_manage_who(&args[1..]),
        "peek" => run_manage_peek(&args[1..]),
        "ask" => run_manage_ask(&args[1..]),
        "send" => run_manage_send(&args[1..]),
        "start" => run_manage_start(&args[1..]),
        "interrupt" => run_manage_interrupt(&args[1..]),
        "answer" => run_manage_answer(&args[1..]),
        "rename" => run_manage_rename(&args[1..]),
        "close" | "close-agent" | "close_agent" => run_manage_close(&args[1..]),
        "tasks" => run_manage_tasks(&args[1..]),
        "result" => run_manage_result(&args[1..]),
        "cancel" | "cancel-task" | "cancel_task" => run_manage_cancel(&args[1..]),
        "resolve-delivery" | "resolve_delivery" | "resolve" => {
            run_manage_resolve_delivery(&args[1..])
        }
        "pair" => run_manage_pair(&args[1..]),
        "upgrade" => run_manage_upgrade(&args[1..]),
        "connections" => run_manage_connections(&args[1..]),
        "revoke" => run_manage_revoke(&args[1..]),
        "session" => run_manage_session(&args[1..]),
        "desktop-plan" | "plan" => run_manage_desktop_plan(&args[1..]),
        other => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                format!(
                    "manage: unknown subcommand {other} (expected who, peek, ask, send, start, interrupt, answer, rename, close, tasks, result, cancel, resolve-delivery, pair, upgrade, connections, revoke, session, desktop-plan)"
                ),
            )
            .with_next_step("Run `patmat manage --help` for usage.")
            .normalized();
            eprintln!("{}", err.cli_text());
            err.exit_code
        }
    }
}

fn print_manage_help(sub: &str) {
    let text = match sub {
        "manage" => "\
usage: patmat manage <who|peek|ask|send|start|interrupt|answer|rename|close|tasks|result|cancel|resolve-delivery|pair|upgrade|connections|revoke|session|desktop-plan> [options]

Explicit cross-session management CLI (works in plain terminals and inside herdr/Herdr app
without borrowing any pane's agent identity). Every live operation requires local OS user
authentication (macOS LocalAuthentication Touch ID/password, Linux Polkit/PAM, or Windows native
user authentication) or an active kernel-bound CLI management session opened with
`patmat manage session start`; `--yes` bypass is forbidden. `pair`, `upgrade`, and `revoke`
ALWAYS require independent local user authentication.

Subcommands:
  who               List live agents across all workspace sessions (per-session with parent-child, role, task, turn, elapsed)
  peek              Read bounded recent screen output, current turn, status, and eligible dialog options of any live agent
  ask               Ask a live Main Agent or Sub-Agent across sessions (explicit reply, UTF-8 body on stdin)
  send              Send a management message/task to a live Main Agent or Sub-Agent (auto-result + reply fallback)
  start             Independently launch a new Main Agent (never a sub-agent) on a chosen host, session, dir, CLI/preset, and optional first prompt
  interrupt         Interrupt only the targeted live turn of a Main Agent or Sub-Agent without closing its session
  answer            Answer a recognized blocking dialog using a one-shot daemon-issued prompt_id and structured --choice or --text-stdin
  rename            Safely rename a live Main Agent (preserves sub-agents, queue, asks, IDs; rejects sub-agent/stale/conflict; leaves long-term cards untouched)
  close             Safely close a live Main Agent or Sub-Agent (direct only when verified idle; otherwise lists impact scope and requires --force --confirm-snapshot)
  tasks             List in-flight and historical cross-entry tasks (summary by default; read full body with `result`)
  result            Query status/reply/auto-result of a task by `<id>` or `--operation`
  cancel            Cancel any unstarted queued task by `<id>` or `--operation`
  resolve-delivery  Resolve a paused `delivery_unknown` item (`confirm-received`, `abandon`, or confirmed `redispatch`)
  pair              Pair a Desktop app (on supported platforms) for `patmat-manage` MCP access
  upgrade           Explicitly confirm upgrading one paired Desktop client from legacy 3-tool scope to Phase 3 scope
  connections       List paired/revoked Desktop management clients, scope, and active connections
  revoke            Revoke a paired Desktop management client's credentials
  session           Start, inspect, or stop a kernel-bound continuous CLI management session (15m idle expiry)
  desktop-plan      Show read-only discovery, config isolation, and credential-free registration plan for all 4 desktop clients

Run `patmat manage <subcommand> --help` for options, `--` rules, and common failures.
Common failures:
  exit 2 (usage)        `--yes` / `-y` passed (forbidden for management auth)
  exit 9 (auth_denied)  Local user authentication cancelled or failed",

        "resolve-delivery" | "resolve" => "\
usage: patmat manage resolve-delivery <id> --action <confirm-received|abandon|redispatch> [options]
       patmat manage resolve-delivery --operation <operation_id> --action <confirm-received|abandon|redispatch> [options]
       patmat manage resolve <id> --action <...> [options]

Resolve a paused `delivery_unknown` item after automatic verification by original instance, input
marker, and turn. Uses an active bound CLI management session or requires local user auth.
Human decisions are stored separately from host delivery evidence (`delivery` stays `unknown` and
`host_receipt_recorded` stays `false`; human confirmation is never execution or acceptance).

Options:
  --operation OP_ID       Resolve by `op_<hex>` operation ID instead of message `<id>`
  --action ACTION         Required: `confirm-received` (or `confirm_received`), `abandon`, or `redispatch`
  --confirm-not-received  Required for `redispatch`: confirms original target was verified not to have received it
  --confirm-redispatch    Required for `redispatch`: explicit user confirmation to allocate a linked new ID and re-dispatch
  --user-confirmed        Alias for `--confirm-redispatch`
  --note TEXT             Optional single-line audit note (<= 256 bytes, stored separately from host receipt)
  --json                  Emit structured JSON output
  --                      End option parsing; next argument is `<id>`
  -h, --help              Show this help message (never triggers auth)

Common failures:
  exit 2 (usage)             Invalid flags or missing `--action`
  exit 5 (unknown_id)        Task ID not found
  exit 9 (auth_denied)       Local user authentication cancelled
  exit 11 (invalid_argument) `redispatch` attempted without both `--confirm-not-received` and `--confirm-redispatch`
  exit 12 (operation_conflict) Already resolved by another entry, or late evidence/auto-verification confirmed receipt",

        "cancel" => "\
usage: patmat manage cancel <id> [--json] [--help]
       patmat manage cancel --operation <operation_id> [--json] [--help]

Cancel any unstarted queued task (`ask` or `tell`) before delivery begins.
Uses an active bound CLI management session or requires local user authentication.
Once delivery has started (`sending`), outcome is unknown, or the task is running, cancellation
fails cleanly without falsely reporting cancelled and guides to interrupt instead.

Options:
  --operation OP_ID  Cancel by `op_<hex>` operation ID instead of message `<id>`
  --json             Emit structured JSON output
  --                 End option parsing; next argument is `<id>`
  -h, --help         Show this help message (never triggers auth)

Common failures:
  exit 5 (unknown_id)     Task ID not found
  exit 9 (auth_denied)    Local user authentication cancelled
  exit 11 (cannot_cancel) Delivery already started, unknown, running, or already terminal",

        "who" => "\
usage: patmat manage who [--poll] [--json] [--help]

List live agents across all local `herdr` and `hc` workspace sessions (uses bound CLI session if active, otherwise requires local user auth).

Options:
  --poll      Passive polling read (does not extend an active CLI management session idle timer)
  --json      Emit structured JSON output
  --          End option parsing (no positional arguments accepted)
  -h, --help  Show this help message (never triggers auth)

Common failures:
  exit 9 (auth_denied)  Local user authentication cancelled",

        "peek" => "\
usage: patmat manage peek <target> [--lines N] [--poll] [--json] [--help]

Read bounded recent screen lines, live status, active turn, block reason, and eligible
structured dialog actions for any live Main Agent or bound Sub-Agent across workspace sessions.
Zero screen bodies are ever persisted to SQLite, WAL, backups, or logs.

Options:
  --lines N   Number of recent screen lines to return (default: 30, range: 1..=200)
  --poll      Passive polling read (does not extend an active CLI management session idle timer)
  --json      Emit structured JSON output
  --          End option parsing; next argument is `<target>`
  -h, --help  Show this help message (never triggers auth)

Common failures:
  exit 5 (ambiguous_target) Disambiguate target using session-qualified address
  exit 9 (auth_denied)      Local user authentication cancelled",

        "interrupt" => "\
usage: patmat manage interrupt <target> [--turn N] [--ask ID] [--abandon] [--timeout SECONDS] [--json] [--help]

Interrupt ONLY the targeted live turn of a Main Agent or bound Sub-Agent while preserving its
underlying terminal/agent session. Late interrupts targeting an already-closed turn never harm
a newer turn; unconfirmed stops report `unknown` cleanly.

Options:
  --turn N              Target a specific turn number (integer >= 1)
  --ask, --ask-id ID    Target a specific active task/ask ID (`req_...`)
  --abandon             Explicitly abandon an unconfirmed `stopping` turn (requires `--turn` or `--ask`)
  --timeout SECONDS     Seconds to wait for stop confirmation (default: 5, range: 1..=30)
  --json                Emit structured JSON output
  --                    End option parsing; next argument is `<target>`
  -h, --help            Show this help message (never triggers auth)

Common failures:
  exit 2 (invalid_argument) `--abandon` without `--turn` or `--ask`
  exit 7 (operation_unknown) Interrupt sent, but idle/stop confirmation could not be verified
  exit 9 (auth_denied)      Local user authentication cancelled
  exit 11 (operation_conflict) Turn already closed, wrong turn/ask, or task still queued
  exit 12 (client_unsupported) Target host/client (e.g. `dsh`) does not support pane interrupt",

        "answer" => "\
usage: patmat manage answer <target> --prompt-id ID (--choice ACTION | --text-stdin) [--json] [--help]

Respond to a recognized blocking dialog on a live Main Agent or bound Sub-Agent using a one-shot
daemon-issued `prompt_id` from `patmat manage peek <target>` and either a strictly constrained
structured `--choice` from `allowed_actions` OR `--text-stdin` (only when `peek` advertised
`text_input` for that prompt). Arbitrary keys/text injection (`--keys`, `--text`, `--input`) are
forbidden. Login, directory trust, and Hook dialogs remain strictly human-only. Neither dialog
screens nor answer inputs are ever persisted.

Options:
  --prompt-id ID    One-shot daemon-issued prompt ID (`prm_<32 hex>`) from `patmat manage peek`
  --choice ACTION   Structured action from `allowed_actions` (`1`..`9`, `yes`, `no`, `always`, `cancel`)
  --text-stdin      Read prompt-bounded single-line text from stdin (mutually exclusive with --choice;
                    only accepted when `peek` advertised `text_input` for this `prompt_id`)
  --json            Emit structured JSON output
  --                End option parsing; next argument is `<target>`
  -h, --help        Show this help message (never triggers auth)

Common failures:
  exit 2 (usage/invalid_argument) Missing/invalid flags or unsupported raw keys/text
  exit 5 (request_expired)        `prompt_id` expired past TTL; re-run `patmat manage peek`
  exit 6 (blocked)                Human-only dialog (login, directory trust, Hook, or unrecognized)
  exit 7 (operation_unknown)      Key/text delivery or read-back could not be confirmed (`retry_safe=false`)
  exit 9 (auth_denied)            Local user authentication cancelled or caller mismatch
  exit 11 (operation_conflict)    Prompt already consumed, disappeared, superseded, or turn drifted
  exit 12 (client_unsupported / daemon_capability_unsupported)
                                  Target host/client (e.g. `dsh`) or legacy daemon does not support dialog answering / `--text-stdin`",

        "ask" => "\
usage: patmat manage ask <target> [-s SUBJECT] [--wait SECONDS] [--body-only | --json] [--help] <<'EOF'
  <UTF-8 message body>
EOF

Send a cross-session management ask to `<target>` (Main Agent or bound Sub-Agent; waits for explicit `patmat reply`).
Uses an active bound CLI session or requires local user authentication; never borrows a pane's agent identity.

Stdin body specification:
  The message body MUST be valid UTF-8 on non-TTY stdin (prefer `<<'EOF'`).

Options:
  -s, --subject TEXT    Explicit single-line subject
  --wait, --timeout S   Wait up to S seconds (0..=3600) for a reply
  --body-only           With `--wait S` (S > 0), print ONLY the reply body to stdout
  --json                Emit structured JSON output (mutually exclusive with --body-only)
  --                    End option parsing; next argument is `<target>`
  -h, --help            Show this help message (never reads stdin or triggers auth)

Common failures:
  exit 2 (usage)            Stdin is a TTY, `--yes` passed, or `--body-only` without `--wait`
  exit 5 (ambiguous_target) Disambiguate target using session-qualified address
  exit 9 (auth_denied)      Local user authentication cancelled",

        "send" => "\
usage: patmat manage send <target> [-s SUBJECT] [--wait SECONDS] [--body-only | --json] [--help] <<'EOF'
  <UTF-8 message body>
EOF

Send a cross-session management message/task to `<target>` (Main Agent or bound Sub-Agent).
Supports Codex CLI automatic final-output matching while preserving the explicit `patmat reply` path;
queues safely behind active turns without interrupting busy work.

Stdin body specification:
  The message body MUST be valid UTF-8 on non-TTY stdin (prefer `<<'EOF'`).

Options:
  -s, --subject TEXT    Explicit single-line subject
  --wait, --timeout S   Wait up to S seconds (0..=3600) for the result
  --body-only           With `--wait S` (S > 0), print ONLY the result body to stdout
  --json                Emit structured JSON output (mutually exclusive with --body-only)
  --                    End option parsing; next argument is `<target>`
  -h, --help            Show this help message (never reads stdin or triggers auth)

Common failures:
  exit 2 (usage)            Stdin is a TTY, `--yes` passed, or `--body-only` without `--wait`
  exit 5 (ambiguous_target) Disambiguate target using session-qualified address
  exit 9 (auth_denied)      Local user authentication cancelled",

        "start" => "\
usage: patmat manage start --host <herdr|hc> [--session NAME] [--cwd DIR] [<kind>] [--preset NAME] [--full-name NAME] [--name SHORT] [--role TEXT] [--prompt TEXT [-s SUBJECT] | --no-prompt] [--wait SECONDS] [--body-only | --json] [-- CLI args...]

Independently launch a new Main Agent (never a parent's sub-agent) in the selected host, workspace
session, and working directory. Closing this CLI does not terminate the launched Main Agent.
Returns operation_id, instance identity, and first-prompt progress or failure stage separately;
if startup succeeds but the first prompt fails, the original Main Agent instance stays recoverable.

Options:
  --host HOST           Target workspace host (`herdr` or `hc`; `dsh` returns exit 12)
  --session NAME        Target workspace session name or session_id (required if multiple run on host)
  --cwd DIR             Working directory for the new Main Agent (defaults to preset cwd or current dir)
  --preset NAME         Main Agent preset (scope=main: `main` or `[main.presets.<name>]`)
  --full-name NAME      Explicit Main Agent full name / address name
  --name, --short TEXT  Optional short display label (<= 12 display cols)
  --role TEXT           Optional card role text
  --prompt TEXT         Optional first prompt (or pipe non-empty UTF-8 on non-TTY stdin)
  -s, --subject TEXT    Optional single-line subject for the first prompt
  --no-prompt           Explicitly launch start-only without reading stdin
  --wait, --timeout S   With a first prompt, wait up to S seconds (0..=3600) for the result
  --body-only           With `--wait S` (S > 0), print ONLY the result body to stdout
  --json                Emit structured JSON output (mutually exclusive with --body-only)
  --                    Forward all remaining tokens as extra CLI arguments
  -h, --help            Show this help message (never triggers auth)",

        "rename" => "\
usage: patmat manage rename <target> <new-full-name> [--name SHORT] [--json] [--help]
       patmat manage rename <target> --full-name <new-full-name> [--name SHORT] [--json] [--help]

Safely rename a live Main Agent (sub-agent renaming is rejected). Preserves instance_id, active
sub-agents, pending delivery queue items, open asks, receive addresses, and reply paths. Rejects
same-name conflicts and stale instances. Does NOT modify long-term cards (`patmat card --remember`
is still required to persist across restarts).

Options:
  --full-name NAME      New full name for the Main Agent (alternative to second positional arg)
  --name, --short TEXT  Optional new short display label (<= 12 display cols)
  --json                Emit structured JSON output
  --                    End option parsing
  -h, --help            Show this help message (never triggers auth)",

        "close" => "\
usage: patmat manage close <target> [--force --confirm-snapshot <cls_id>] [--json] [--help]

Safely close a live Main Agent or Sub-Agent across workspace sessions. Direct close succeeds ONLY
when the target is positively verified idle with zero running turns, zero pending/unknown queue
items, zero unsent draft input, and zero working/impacted owned sub-agents.

If any impact exists (or idle cannot be verified), close is refused without touching the host and
an impact scope summary (never leaking draft text) is returned together with a one-shot
`confirm_snapshot_id` (`cls_<32 hex>`). Re-run with `--force --confirm-snapshot <cls_id>` after
explicitly confirming the listed impact; the daemon re-verifies live state right before closing
and refuses again with a fresh snapshot if impact changed.

Closing a Main Agent cascades ONLY to its actual owned sub-agents (never independent colleagues),
wakes blocked waiters, and reports per-item actual outcomes. `--yes` / `-y` is forbidden.

Options:
  --force                     Execute a confirmed close after reviewing the impact scope
  --confirm-snapshot ID       One-shot `cls_<32 hex>` snapshot token from the prior close preview
  --json                      Emit structured JSON output
  --                          End option parsing
  -h, --help                  Show this help message (never triggers auth)

Common failures:
  exit 2 (usage)              Invalid flags or `--yes` / `-y` passed
  exit 5 (stale_instance)     Target instance already exited or was replaced
  exit 9 (auth_denied)        Local user authentication cancelled
  exit 11 (invalid_argument)  `--confirm-snapshot` passed without `--force`
  exit 12 (operation_conflict) Confirmation required or impact changed since preview",

        "tasks" => "\
usage: patmat manage tasks [--project TEXT] [--agent TEXT] [--status STATUS] [--kind KIND] [--since MS] [--until MS] [--limit N] [--poll] [--json] [--help]

List in-flight and historical tasks across management delegations, parent-child turns, and peer asks.
Returns concise summaries by default (origin, target, ID, status, timestamps, elapsed); read full
bodies on demand with `patmat manage result <id>`. Never suppresses any pending notification.

Options:
  --project TEXT    Filter by project/cwd/session substring
  --agent TEXT      Filter by agent address, name, pane, or instance ID
  --status STATUS   Filter by status (`in_flight`, `historical`, `queued`, `active`, `answered`, `clarification`, `refused`, `failed`, `interrupted`, etc.)
  --kind KIND       Filter by task kind (`management_send`, `management_ask`, `parent_spawn_prompt`, `parent_child_ask`, `peer_ask`)
  --since MS        Only include tasks created at or after UTC ms timestamp
  --until MS        Only include tasks created at or before UTC ms timestamp
  --limit N         Maximum rows to return (default: 50, max: 500)
  --poll            Passive polling read (does not extend an active CLI management session idle timer)
  --json            Emit structured JSON output
  --                End option parsing
  -h, --help        Show this help message (never triggers auth)",

        "result" => "\
usage: patmat manage result <id> [--wait SECONDS] [--poll] [--body-only | --json] [--help]
       patmat manage result --operation <operation_id> [--wait SECONDS] [--poll] [--body-only | --json] [--help]

Query the status and reply of a management ask (uses bound CLI session if active, otherwise requires local user auth).

Options:
  --operation OP_ID     Look up by `op_<hex>` operation ID
  --wait, --timeout S   Wait up to S seconds (0..=3600) for a reply
  --poll                Passive polling read (does not extend an active CLI management session idle timer)
  --body-only           Print ONLY the reply body to stdout (exit 14 if no reply)
  --json                Emit structured JSON output (mutually exclusive with --body-only)
  --                    End option parsing; next argument is `<id>`
  -h, --help            Show this help message (never triggers auth)

Common failures:
  exit 5 (request_expired) Ask expired past configured retention window
  exit 9 (auth_denied)     Local user authentication cancelled
  exit 14 (no_reply)       With `--body-only`, ask has not received a reply yet",

        "pair" => "\
usage: patmat manage pair <antigravity-desktop|codex-desktop|deepseek-desktop|claude-desktop> --app <absolute-app-bundle-path> [--scope legacy_basic|full] [--json] [--help]

Pair a macOS Desktop app by verifying its bundle signature and storing a private `0600` credential
under `~/.local/state/patmat/credentials/` (never written to shared Desktop configs).
ALWAYS requires independent local user authentication (never covered by a CLI management session).

Options:
  --app PATH              Absolute path to the macOS `.app` bundle
  --scope legacy_basic|full  Capability scope (default: legacy_basic; explicit `--scope full` or `manage upgrade` grants Phase 3 scope)
  --json                  Emit structured JSON output
  --                      End option parsing; next argument is `<client-id>`
  -h, --help              Show this help message (never triggers auth)

Common failures:
  exit 2 (invalid_argument) Unknown desktop client ID or relative `--app` path
  exit 9 (auth_denied)      Local user authentication cancelled or bundle signature invalid",

        "upgrade" => "\
usage: patmat manage upgrade <antigravity-desktop|codex-desktop|deepseek-desktop|claude-desktop> [--json] [--help]

Explicitly confirm upgrading a single paired Desktop management client from legacy 3-tool scope
(`legacy_basic`) to Phase 3 full management scope (`full`). Other paired clients remain unchanged.
ALWAYS requires independent local user authentication (never covered by a CLI management session).

Options:
  --json      Emit structured JSON output
  --          End option parsing; next argument is `<client-id>`
  -h, --help  Show this help message (never triggers auth)",

        "connections" => "\
usage: patmat manage connections [--poll] [--json] [--help]

List paired/revoked Desktop management clients, capability scope, and active connections.

Options:
  --poll      Passive polling read (does not extend an active CLI management session idle timer)
  --json      Emit structured JSON output
  --          End option parsing (no positional arguments accepted)
  -h, --help  Show this help message (never triggers auth)",

        "revoke" => "\
usage: patmat manage revoke <client-id> [--json] [--help]

Revoke a paired Desktop management client and remove its active credential.
ALWAYS requires independent local user authentication (never covered by a CLI management session).

Options:
  --json      Emit structured JSON output
  --          End option parsing; next argument is `<client-id>`
  -h, --help  Show this help message (never triggers auth)

Common failures:
  exit 9 (auth_denied)  Local user authentication cancelled",

        "session" => "\
usage: patmat manage session <start|status|stop> [--json] [--help]

Manage a continuous CLI management session bound strictly to the current verifiable CLI instance
(kernel parent PID, start time, executable, controlling TTY, and live Main Agent when inside Herdr).
Expires after 15 minutes idle, upon instance exit, or via `session stop`. Background polling does
not extend the idle timeout. Child processes, sub-agents, copied environments, and reopened
terminals in the same TTY never inherit the session. `pair`, `upgrade`, and `revoke` always
require independent local user authentication.

Subcommands:
  start   Authenticate locally and start a bound CLI management session
  status  Passive read-only status check (never extends idle timeout or prompts auth)
  stop    Immediately terminate the bound CLI management session",

        "desktop-plan" => "\
usage: patmat manage desktop-plan [--home DIR] [--applications-dir DIR] [--json] [--help]

Inspect all four supported macOS desktop management clients (Antigravity Desktop, Codex Desktop,
DeepSeek Harness Desktop, Claude Desktop) strictly read-only and emit per-client discovery,
configuration isolation (`desktop_dedicated`, `shared_with_cli`, `in_app_settings_only`),
pairing/upgrade state, verification status, and credential-free registration plans.",

        _ => "Run `patmat manage --help` for usage.",
    };
    println!("{text}");
}

fn authorize_cli_on_connection(
    client: &mut DaemonClient,
    operation: ManageCliOperation,
) -> Result<ManageAuthorizeResult, PatmatError> {
    let tty_path = probe_client_tty();
    let params = ManageAuthorizeParams::Cli {
        operation,
        tty_path,
    };
    client.call_with_timeout("manage_authorize", &params, AUTH_IPC_TIMEOUT)
}

/// Try to reuse an active kernel-bound continuous CLI management session for non-admin management
/// commands (`who`, `ask`, `result`, `connections`), falling back transparently to per-operation
/// local user authentication when no valid bound session exists (Issue #35 AC3; ADR 0005).
///
/// NEVER called for `pair`, `upgrade`, or `revoke` (those always require independent local auth).
/// Collect host caller claims for CLI management session binding (`CliSessionStart`,
/// `CliSessionStatus`, `ManagementAuth::CliSession`), preserving partial host env hints
/// (e.g. `HERDR_ENV=1` without `HERDR_PANE_ID`, or `HC_TERMINAL_SOCKET`/`HC_SCOPE` after
/// unsetting `HC_TERMINAL_ID`) so the daemon can fail closed instead of treating a stripped host
/// environment as an outside-host standalone terminal (Issue #35 AC3; Spec Review Blocker #3).
fn collect_manage_cli_caller_claims() -> Option<patmat_core::identity::CallerClaims> {
    if let Ok(claims) = crate::cli::collect_caller_claims(None) {
        return Some(claims);
    }
    let non_empty = |k: &str| {
        std::env::var(k)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let pid = Some(std::process::id());
    if non_empty("HERDR_ENV").is_some() || non_empty("HERDR_PANE_ID").is_some() {
        return Some(patmat_core::identity::CallerClaims {
            host: Some(patmat_core::identity::HostKind::Herdr),
            pane_id: non_empty("HERDR_PANE_ID"),
            socket_path: non_empty("HERDR_SOCKET_PATH"),
            cwd,
            pid,
            ..patmat_core::identity::CallerClaims::default()
        });
    }
    if non_empty("HC_TERMINAL_ID").is_some()
        || non_empty("HC_TERMINAL_SOCKET").is_some()
        || non_empty("HC_SCOPE").is_some()
    {
        return Some(patmat_core::identity::CallerClaims {
            host: Some(patmat_core::identity::HostKind::Hc),
            pane_id: non_empty("HC_TERMINAL_ID"),
            hc_terminal_socket: non_empty("HC_TERMINAL_SOCKET"),
            hc_scope: non_empty("HC_SCOPE"),
            cwd,
            pid,
            ..patmat_core::identity::CallerClaims::default()
        });
    }
    None
}

fn authorize_cli_or_session(
    client: &mut DaemonClient,
    operation: ManageCliOperation,
    passive: bool,
) -> Result<(ManagementAuth, Option<String>), PatmatError> {
    let tty_path = probe_client_tty();
    let caller = collect_manage_cli_caller_claims();
    let status_params = ManageAuthorizeParams::CliSessionStatus {
        tty_path,
        caller: caller.clone(),
    };
    if let Ok(status_res) = client.call_with_timeout::<_, ManageAuthorizeResult>(
        "manage_authorize",
        &status_params,
        MANAGE_ADMIN_IPC_TIMEOUT,
    ) {
        if let Some(sess) = status_res.cli_session {
            if sess.active {
                if let Some(session_id) = sess.session_id {
                    return Ok((
                        ManagementAuth::CliSession {
                            session_id,
                            passive,
                            caller,
                        },
                        None,
                    ));
                }
            }
        }
    }

    let auth_res = authorize_cli_on_connection(client, operation)?;
    let Some(grant_id) = auth_res.grant_id else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "daemon returned no CLI grant",
        ));
    };
    Ok((
        ManagementAuth::Cli {
            grant_id: grant_id.clone(),
        },
        Some(grant_id),
    ))
}

fn run_manage_who(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut passive = false;
    let mut after_sep = false;
    for a in args {
        if !after_sep {
            match a.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("who");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                "--poll" => {
                    passive = true;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("manage who: unknown argument {a}"),
        )
        .with_next_step("Run `patmat manage who --help` for usage.");
        print_manage_err(&err, want_json_hint);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let (auth, _) = match authorize_cli_or_session(&mut client, ManageCliOperation::Who, passive) {
        Ok(a) => a,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };

    let params = ListAgentsParams { auth };
    match client.call_with_timeout::<_, ListAgentsResult>(
        "list_agents",
        &params,
        MANAGE_WHO_IPC_TIMEOUT,
    ) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": [] });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", format_list_agents_text(&res));
            }
            0
        }
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_manage_peek(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut passive = false;
    let mut lines: Option<usize> = None;
    let mut target: Option<String> = None;
    let mut after_sep = false;

    let mut i = 0;
    while i < args.len() {
        let cur = args[i].as_str();
        if !after_sep {
            match cur {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("peek");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--poll" => {
                    passive = true;
                    i += 1;
                    continue;
                }
                "--lines" => {
                    let Some(raw) = args.get(i + 1) else {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "manage peek: --lines requires an integer value",
                        )
                        .with_stage("input")
                        .with_next_step("Run `patmat manage peek --help` for usage.");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    };
                    match parse_manage_peek_lines(raw) {
                        Ok(n) => lines = Some(n),
                        Err(err) => {
                            print_manage_err(&err, want_json_hint);
                            return err.exit_code;
                        }
                    }
                    i += 2;
                    continue;
                }
                s if s.starts_with("--lines=") => {
                    let raw = &s["--lines=".len()..];
                    match parse_manage_peek_lines(raw) {
                        Ok(n) => lines = Some(n),
                        Err(err) => {
                            print_manage_err(&err, want_json_hint);
                            return err.exit_code;
                        }
                    }
                    i += 1;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage peek: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat manage peek --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if target.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat manage peek <target> [--lines N] [--poll] [--json]",
            )
            .with_next_step("Run `patmat manage peek --help` for usage.");
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        target = Some(cur.to_string());
        i += 1;
    }

    let Some(to) = target.filter(|s| !s.trim().is_empty()) else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat manage peek <target> [--lines N] [--poll] [--json]",
        )
        .with_next_step("Run `patmat manage peek --help` for usage.");
        print_manage_err(&err, as_json);
        return err.exit_code;
    };
    if let Err(err) = parse_management_target(&to) {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    if let Err(err) =
        client.require_capability(capability::MANAGEMENT_OBSERVE_CONTROL_V1, "manage peek")
    {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }

    let peek_args = PeekAgentArgs { to, lines };
    let (auth, _) = match authorize_cli_or_session(
        &mut client,
        ManageCliOperation::PeekAgent {
            args: peek_args.clone(),
        },
        passive,
    ) {
        Ok(a) => a,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };

    let params = PeekAgentParams {
        auth,
        args: peek_args,
    };
    match client.call_with_timeout::<_, PeekAgentResult>(
        "peek_agent",
        &params,
        MANAGE_PEEK_IPC_TIMEOUT,
    ) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", res.render_text());
                for w in &res.warnings {
                    eprintln!("patmat: warning: {w}");
                }
            }
            0
        }
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn parse_manage_peek_lines(raw: &str) -> Result<usize, PatmatError> {
    let parsed = raw.parse::<usize>().map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "manage peek: --lines must be an integer between {PEEK_MIN_LINES} and {PEEK_MAX_LINES} (got '{raw}')"
            ),
        )
        .with_stage("input")
    })?;
    validate_peek_lines(Some(parsed))?;
    Ok(parsed)
}

fn parse_manage_positive_turn(flag: &str, raw: &str) -> Result<i64, PatmatError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{flag} must be a positive integer >= 1 (got '{raw}')"),
        )
        .with_stage("input"));
    }
    let v: i64 = raw.parse().map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{flag} value '{raw}' is out of range"),
        )
        .with_stage("input")
    })?;
    if v < 1 {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{flag} must be >= 1 (got {v})"),
        )
        .with_stage("input"));
    }
    Ok(v)
}

fn parse_manage_stop_timeout(raw: &str) -> Result<u64, PatmatError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("--timeout must be an integer between 1 and {MAX_STOP_TIMEOUT_SECONDS}: {raw}"),
        )
        .with_stage("input"));
    }
    let secs: u64 = raw.parse().map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("--timeout value {raw} is out of range (1..={MAX_STOP_TIMEOUT_SECONDS})"),
        )
        .with_stage("input")
    })?;
    if secs == 0 || secs > MAX_STOP_TIMEOUT_SECONDS {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("--timeout must be between 1 and {MAX_STOP_TIMEOUT_SECONDS} (got {secs})"),
        )
        .with_stage("input"));
    }
    Ok(secs)
}

fn run_manage_interrupt(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut target: Option<String> = None;
    let mut turn: Option<i64> = None;
    let mut ask_id: Option<String> = None;
    let mut abandon = false;
    let mut timeout_seconds: Option<u64> = None;
    let mut after_sep = false;

    let mut i = 0;
    while i < args.len() {
        let cur = args[i].as_str();
        if !after_sep {
            if cur == "--" {
                after_sep = true;
                i += 1;
                continue;
            }
            if cur == "-h" || cur == "--help" {
                print_manage_help("interrupt");
                return 0;
            }
            if cur == "--json" {
                as_json = true;
                i += 1;
                continue;
            }
            if cur == "--abandon" {
                abandon = true;
                i += 1;
                continue;
            }
            if cur == "--turn" {
                if turn.is_some() {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        "manage interrupt: duplicate --turn option",
                    );
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                let Some(raw) = args.get(i + 1) else {
                    let err = PatmatError::new(ErrorCode::Usage, "--turn needs a value");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                match parse_manage_positive_turn("--turn", raw) {
                    Ok(v) => turn = Some(v),
                    Err(err) => {
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                }
                i += 2;
                continue;
            }
            if let Some(val) = cur.strip_prefix("--turn=") {
                if turn.is_some() {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        "manage interrupt: duplicate --turn option",
                    );
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                match parse_manage_positive_turn("--turn", val) {
                    Ok(v) => turn = Some(v),
                    Err(err) => {
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                }
                i += 1;
                continue;
            }
            if cur == "--ask" || cur == "--ask-id" {
                if ask_id.is_some() {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        "manage interrupt: duplicate --ask/--ask-id option",
                    );
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                let Some(raw) = args.get(i + 1).filter(|s| !s.trim().is_empty()) else {
                    let err = PatmatError::new(ErrorCode::Usage, format!("{cur} needs a value"));
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                if let Err(err) = validate_opaque_id(raw.trim()) {
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                ask_id = Some(raw.trim().to_string());
                i += 2;
                continue;
            }
            if let Some(val) = cur
                .strip_prefix("--ask=")
                .or_else(|| cur.strip_prefix("--ask-id="))
            {
                if ask_id.is_some() {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        "manage interrupt: duplicate --ask/--ask-id option",
                    );
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                if let Err(err) = validate_opaque_id(val.trim()) {
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                ask_id = Some(val.trim().to_string());
                i += 1;
                continue;
            }
            if cur == "--timeout" || cur == "--timeout-seconds" {
                if timeout_seconds.is_some() {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        "manage interrupt: duplicate --timeout option",
                    );
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                let Some(raw) = args.get(i + 1) else {
                    let err = PatmatError::new(ErrorCode::Usage, format!("{cur} needs a value"));
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                match parse_manage_stop_timeout(raw) {
                    Ok(secs) => timeout_seconds = Some(secs),
                    Err(err) => {
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                }
                i += 2;
                continue;
            }
            if let Some(val) = cur
                .strip_prefix("--timeout=")
                .or_else(|| cur.strip_prefix("--timeout-seconds="))
            {
                if timeout_seconds.is_some() {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        "manage interrupt: duplicate --timeout option",
                    );
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                match parse_manage_stop_timeout(val) {
                    Ok(secs) => timeout_seconds = Some(secs),
                    Err(err) => {
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                }
                i += 1;
                continue;
            }
            if cur.starts_with('-') {
                let err = PatmatError::new(
                    ErrorCode::Usage,
                    format!("manage interrupt: unknown argument {cur}"),
                )
                .with_next_step("Run `patmat manage interrupt --help` for usage.");
                print_manage_err(&err, want_json_hint);
                return err.exit_code;
            }
        }
        if target.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat manage interrupt <target> [--turn N] [--ask ID] [--abandon] [--timeout SECONDS] [--json]",
            )
            .with_next_step("Run `patmat manage interrupt --help` for usage.");
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        target = Some(cur.to_string());
        i += 1;
    }

    let Some(to) = target.filter(|s| !s.trim().is_empty()) else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat manage interrupt <target> [--turn N] [--ask ID] [--abandon] [--timeout SECONDS] [--json]",
        )
        .with_next_step("Run `patmat manage interrupt --help` for usage.");
        print_manage_err(&err, as_json);
        return err.exit_code;
    };
    if let Err(err) = parse_management_target(&to) {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }
    if abandon && turn.is_none() && ask_id.is_none() {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            "manage interrupt --abandon requires --turn N or --ask ID to prevent abandoning the wrong turn.",
        )
        .with_stage("input");
        print_manage_err(&err, as_json);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    if let Err(err) = client.require_capability(
        capability::MANAGEMENT_OBSERVE_CONTROL_V1,
        "manage interrupt",
    ) {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }

    let interrupt_args = InterruptAgentArgs {
        to,
        turn,
        ask_id,
        abandon,
        timeout_seconds,
    };
    let (auth, _) = match authorize_cli_or_session(
        &mut client,
        ManageCliOperation::InterruptAgent {
            args: interrupt_args.clone(),
        },
        false,
    ) {
        Ok(a) => a,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };

    let op_id = format_id(IdKind::Operation, random_16());
    let timeout_secs = interrupt_args
        .timeout_seconds
        .unwrap_or(DEFAULT_STOP_TIMEOUT_SECONDS)
        .min(MAX_STOP_TIMEOUT_SECONDS)
        .saturating_add(MANAGE_INTERRUPT_IPC_HEADROOM_SECS);
    let params = InterruptAgentParams {
        operation_id: op_id.clone(),
        auth,
        args: interrupt_args,
    };
    install_manage_wait_sigint();
    match client.call_cancellable::<_, InterruptAgentResult>(
        "interrupt_agent",
        &params,
        Duration::from_secs(timeout_secs),
        None,
        manage_interrupted,
    ) {
        CancellableCall::Ok(res) => match &res.error {
            None => {
                if as_json {
                    let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.render_text());
                    for w in &res.warnings {
                        eprintln!("patmat: warning: {w}");
                    }
                }
                0
            }
            Some(err) => {
                let err = err.clone().normalized();
                if as_json {
                    let doc = json!({ "ok": false, "data": res, "error": err });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.render_text());
                }
                eprintln!("{}", err.cli_text());
                err.exit_code
            }
        },
        CancellableCall::Err(err) => {
            let err = attach_uncertain_manage_control_op(err, &op_id, "manage interrupt");
            print_manage_err(&err, as_json);
            err.exit_code
        }
        CancellableCall::Cancelled => {
            eprintln!(
                "patmat: interrupted while waiting for manage interrupt confirmation (operation_id={op_id}); inspect target with `patmat manage peek`."
            );
            130
        }
    }
}

fn run_manage_answer(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut target: Option<String> = None;
    let mut prompt_id: Option<String> = None;
    let mut choice: Option<String> = None;
    let mut text_stdin = false;
    let mut after_sep = false;

    let mut i = 0;
    while i < args.len() {
        let cur = args[i].as_str();
        if !after_sep {
            match cur {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("answer");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--prompt-id" => {
                    let Some(raw) = args.get(i + 1) else {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "manage answer: --prompt-id requires a value (prm_<32 hex>)",
                        )
                        .with_stage("input")
                        .with_next_step("Run `patmat manage answer --help` for usage.");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    };
                    prompt_id = Some(raw.clone());
                    i += 2;
                    continue;
                }
                s if s.starts_with("--prompt-id=") => {
                    prompt_id = Some(s["--prompt-id=".len()..].to_string());
                    i += 1;
                    continue;
                }
                "--choice" => {
                    let Some(raw) = args.get(i + 1) else {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "manage answer: --choice requires a structured action from `patmat manage peek` allowed_actions",
                        )
                        .with_stage("input")
                        .with_next_step("Run `patmat manage answer --help` for usage.");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    };
                    choice = Some(raw.clone());
                    i += 2;
                    continue;
                }
                s if s.starts_with("--choice=") => {
                    choice = Some(s["--choice=".len()..].to_string());
                    i += 1;
                    continue;
                }
                "--text-stdin" => {
                    text_stdin = true;
                    i += 1;
                    continue;
                }
                "--keys" | "--raw-keys" | "--text" | "--prompt-text" | "--input" | "-k" => {
                    // Static error: NEVER echo rejected arbitrary keys/text input values.
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        "manage answer: raw keys/text input is not supported; pass a structured --choice from `patmat manage peek` allowed_actions (or --text-stdin when peek advertised text_input).",
                    )
                    .with_stage("input")
                    .with_next_step("Run `patmat manage answer --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                s if s.starts_with("--keys=")
                    || s.starts_with("--raw-keys=")
                    || s.starts_with("--text=")
                    || s.starts_with("--prompt-text=")
                    || s.starts_with("--input=") =>
                {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        "manage answer: raw keys/text input is not supported; pass a structured --choice from `patmat manage peek` allowed_actions (or --text-stdin when peek advertised text_input).",
                    )
                    .with_stage("input")
                    .with_next_step("Run `patmat manage answer --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                other if other.starts_with('-') => {
                    // Strip any `=<value>` payload so sensitive values can never echo to stderr/JSON.
                    let flag_name = other.split('=').next().unwrap_or(other);
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage answer: unknown argument {flag_name}"),
                    )
                    .with_stage("input")
                    .with_next_step("Run `patmat manage answer --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if target.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat manage answer <target> --prompt-id ID (--choice ACTION | --text-stdin) [--json]",
            )
            .with_stage("input")
            .with_next_step("Run `patmat manage answer --help` for usage.");
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        target = Some(cur.to_string());
        i += 1;
    }

    let Some(to) = target.filter(|s| !s.trim().is_empty()) else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat manage answer <target> --prompt-id ID (--choice ACTION | --text-stdin) [--json]",
        )
        .with_stage("input")
        .with_next_step("Run `patmat manage answer --help` for usage.");
        print_manage_err(&err, as_json);
        return err.exit_code;
    };
    if let Err(err) = parse_management_target(&to) {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }
    let Some(prompt_id) = prompt_id.filter(|s| !s.trim().is_empty()) else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "manage answer requires --prompt-id <prm_...> obtained from `patmat manage peek <target>`",
        )
        .with_stage("input")
        .with_next_step("Run `patmat manage peek <target>` first to obtain a one-time prompt_id.");
        print_manage_err(&err, as_json);
        return err.exit_code;
    };
    if !is_id(IdKind::Prompt, prompt_id.trim()) {
        let err = PatmatError::new(
            ErrorCode::InvalidId,
            "manage answer requires a valid daemon-issued prompt_id (prm_<32 hex>)",
        )
        .with_stage("input");
        print_manage_err(&err, as_json);
        return err.exit_code;
    }
    if choice.is_some() && text_stdin {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "manage answer accepts either --choice or --text-stdin, not both",
        )
        .with_stage("input")
        .with_next_step("Run `patmat manage answer --help` for usage.");
        print_manage_err(&err, as_json);
        return err.exit_code;
    }
    let (canonical_choice, validated_prompt_text) = if text_stdin {
        match crate::cli::read_restricted_prompt_text_from_stdin("manage answer") {
            Ok(t) => (String::new(), Some(t)),
            Err(err) => {
                print_manage_err(&err, as_json);
                return err.exit_code;
            }
        }
    } else {
        let Some(raw_choice) = choice else {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "manage answer requires --choice <action> (or --text-stdin when peek advertised text_input)",
            )
            .with_stage("input")
            .with_next_step("Run `patmat manage answer --help` for usage.");
            print_manage_err(&err, as_json);
            return err.exit_code;
        };
        match normalize_structured_choice(&raw_choice) {
            Ok(c) => (c, None),
            Err(err) => {
                print_manage_err(&err, as_json);
                return err.exit_code;
            }
        }
    };

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    if let Err(err) =
        client.require_capability(capability::MANAGEMENT_OBSERVE_CONTROL_V1, "manage answer")
    {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }
    if validated_prompt_text.is_some() {
        if let Err(err) = client.require_capability(
            capability::MANAGED_ANSWER_TEXT_V1,
            "restricted text manage answer",
        ) {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    }

    let answer_args = AnswerDialogArgs {
        to,
        prompt_id: prompt_id.trim().to_string(),
        choice: canonical_choice,
        prompt_text: validated_prompt_text,
    };
    let (auth, _) = match authorize_cli_or_session(
        &mut client,
        ManageCliOperation::AnswerDialog {
            args: answer_args.redacted_for_auth_ipc(),
        },
        false,
    ) {
        Ok(a) => a,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };

    let op_id = format_id(IdKind::Operation, random_16());
    let params = AnswerDialogParams {
        operation_id: op_id.clone(),
        auth,
        args: answer_args,
    };
    match client
        .call_with_timeout::<_, AnswerDialogResult>(
            "answer_dialog",
            &params,
            MANAGE_ANSWER_IPC_TIMEOUT,
        )
        .map_err(|err| attach_uncertain_manage_control_op(err, &op_id, "manage answer"))
    {
        Ok(res) => match &res.error {
            None => {
                if as_json {
                    let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.render_text());
                    for w in &res.warnings {
                        eprintln!("patmat: warning: {w}");
                    }
                }
                0
            }
            Some(err) => {
                let err = err.clone().normalized();
                if as_json {
                    let doc = json!({ "ok": false, "data": res, "error": err });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.render_text());
                }
                eprintln!("{}", err.cli_text());
                err.exit_code
            }
        },
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_manage_ask(args: &[String]) -> i32 {
    run_manage_dispatch(args, false)
}

fn run_manage_send(args: &[String]) -> i32 {
    run_manage_dispatch(args, true)
}

fn read_optional_manage_start_stdin() -> Result<Option<String>, PatmatError> {
    // TTY defaults to start-only: never block waiting on interactive terminal stdin.
    #[cfg(unix)]
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) == 1 };
    #[cfg(windows)]
    let is_tty = patmat::sys_windows::stdin_is_console_tty();
    if is_tty {
        return Ok(None);
    }
    let mut raw_bytes = Vec::new();
    std::io::stdin().read_to_end(&mut raw_bytes).map_err(|e| {
        PatmatError::new(ErrorCode::InvalidBody, format!("failed to read stdin: {e}"))
    })?;
    let text = String::from_utf8(raw_bytes).map_err(|_| {
        PatmatError::new(ErrorCode::InvalidBody, "message body must be valid UTF-8")
    })?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(text))
}

fn preset_config_supplies_main_cwd(paths: &RuntimePaths, preset_name: &str) -> bool {
    let config_path = paths.config_path();
    let cfg = match read_config_file(&config_path) {
        Ok(Some(raw)) => parse_config_toml(&raw).unwrap_or_else(|_| PatmatConfig::default()),
        _ => PatmatConfig::default(),
    };
    let (resolved, _) = resolve_and_validate_presets(&cfg);
    resolved
        .iter()
        .find(|p| p.scope == PresetScope::Main && p.name == preset_name.trim())
        .and_then(|p| p.cwd.as_deref())
        .is_some_and(|c| !c.trim().is_empty())
}

fn run_manage_start(args: &[String]) -> i32 {
    const START_USAGE: &str = "usage: patmat manage start --host <herdr|hc> [--session NAME] [--cwd DIR] [<kind>] [--preset NAME] [--full-name NAME] [--name SHORT] [--role TEXT] [--prompt TEXT [-s SUBJECT] | --no-prompt] [--wait SECONDS] [--body-only | --json] [-- CLI args...]";
    let want_json_hint = want_json_flag(args);
    let mut spec = StartAgentArgs::default();
    let mut as_json = false;
    let mut body_only = false;
    let mut wait_seconds: Option<u64> = None;

    let mut i = 0usize;
    while i < args.len() {
        let cur = args[i].as_str();
        match cur {
            "-h" | "--help" => {
                print_manage_help("start");
                return 0;
            }
            "--" => {
                spec.args = args[i + 1..].to_vec();
                break;
            }
            "--host" => {
                let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                    let err = PatmatError::new(ErrorCode::Usage, "--host needs a value");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                spec.host = v.clone();
                i += 2;
            }
            s if s.starts_with("--host=") => {
                spec.host = s["--host=".len()..].to_string();
                i += 1;
            }
            "--session" => {
                let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                    let err = PatmatError::new(ErrorCode::Usage, "--session needs a value");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                spec.session = Some(v.clone());
                i += 2;
            }
            s if s.starts_with("--session=") => {
                spec.session = Some(s["--session=".len()..].to_string());
                i += 1;
            }
            "--cwd" => {
                let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                    let err = PatmatError::new(ErrorCode::Usage, "--cwd needs a value");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                spec.cwd = Some(v.clone());
                i += 2;
            }
            s if s.starts_with("--cwd=") => {
                spec.cwd = Some(s["--cwd=".len()..].to_string());
                i += 1;
            }
            "--kind" => {
                let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                    let err = PatmatError::new(ErrorCode::Usage, "--kind needs a value");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                spec.kind = Some(v.clone());
                i += 2;
            }
            s if s.starts_with("--kind=") => {
                spec.kind = Some(s["--kind=".len()..].to_string());
                i += 1;
            }
            "--preset" => {
                let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                    let err = PatmatError::new(ErrorCode::Usage, "--preset needs a value");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                spec.preset = Some(v.clone());
                i += 2;
            }
            s if s.starts_with("--preset=") => {
                spec.preset = Some(s["--preset=".len()..].to_string());
                i += 1;
            }
            "--full-name" => {
                let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                    let err = PatmatError::new(ErrorCode::Usage, "--full-name needs a value");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                spec.full_name = Some(v.clone());
                i += 2;
            }
            s if s.starts_with("--full-name=") => {
                spec.full_name = Some(s["--full-name=".len()..].to_string());
                i += 1;
            }
            "--name" | "--short" => {
                let flag = cur;
                let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                    let err = PatmatError::new(ErrorCode::Usage, format!("{flag} needs a value"));
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                spec.name = Some(v.clone());
                i += 2;
            }
            s if s.starts_with("--name=") => {
                spec.name = Some(s["--name=".len()..].to_string());
                i += 1;
            }
            s if s.starts_with("--short=") => {
                spec.name = Some(s["--short=".len()..].to_string());
                i += 1;
            }
            "--role" => {
                let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                    let err = PatmatError::new(ErrorCode::Usage, "--role needs a value");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                spec.role = Some(v.clone());
                i += 2;
            }
            s if s.starts_with("--role=") => {
                spec.role = Some(s["--role=".len()..].to_string());
                i += 1;
            }
            "--prompt" => {
                let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                    let err = PatmatError::new(ErrorCode::Usage, "--prompt needs a value");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                spec.prompt = Some(v.clone());
                i += 2;
            }
            s if s.starts_with("--prompt=") => {
                spec.prompt = Some(s["--prompt=".len()..].to_string());
                i += 1;
            }
            "-s" | "--subject" => {
                let flag = cur;
                let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                    let err = PatmatError::new(ErrorCode::Usage, format!("{flag} needs a value"));
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                };
                spec.subject = Some(v.clone());
                i += 2;
            }
            s if s.starts_with("--subject=") => {
                spec.subject = Some(s["--subject=".len()..].to_string());
                i += 1;
            }
            "--no-prompt" => {
                spec.no_prompt = true;
                i += 1;
            }
            "--wait" | "--timeout" => {
                let flag = cur;
                if i + 1 >= args.len() {
                    let err = PatmatError::new(ErrorCode::Usage, format!("{flag} needs a value"));
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                match parse_wait_seconds(flag, &args[i + 1]) {
                    Ok(v) => wait_seconds = Some(v),
                    Err(err) => {
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                }
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--body-only" => {
                body_only = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                let err = PatmatError::new(
                    ErrorCode::Usage,
                    format!("manage start: unknown argument {other}"),
                )
                .with_next_step("Run `patmat manage start --help` for usage.");
                print_manage_err(&err, want_json_hint);
                return err.exit_code;
            }
            pos => {
                if spec.kind.is_some() {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage start: unexpected positional argument {pos}"),
                    )
                    .with_next_step("Run `patmat manage start --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                spec.kind = Some(pos.to_string());
                i += 1;
            }
        }
    }

    let mode = match ResultOutputMode::from_flags(as_json, body_only) {
        Ok(m) => m,
        Err(err) => {
            print_manage_err(&err, false);
            return err.exit_code;
        }
    };
    let wait_secs = wait_seconds.unwrap_or(0);
    if mode.is_body_only() && wait_secs == 0 {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "manage start: --body-only requires --wait SECONDS (with SECONDS > 0)",
        )
        .with_stage("input");
        print_manage_err(&err, false);
        return err.exit_code;
    }
    if spec.host.trim().is_empty() {
        let err = PatmatError::new(ErrorCode::Usage, START_USAGE);
        print_manage_err(&err, mode.is_json());
        return err.exit_code;
    }
    if spec.kind.is_none() && spec.preset.is_none() {
        let err = PatmatError::new(ErrorCode::Usage, START_USAGE);
        print_manage_err(&err, mode.is_json());
        return err.exit_code;
    }
    if spec.no_prompt && spec.prompt.is_some() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "manage start: cannot combine --no-prompt with --prompt",
        )
        .with_stage("input");
        print_manage_err(&err, mode.is_json());
        return err.exit_code;
    }
    if spec.no_prompt && spec.subject.is_some() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "manage start: cannot combine --no-prompt with --subject",
        )
        .with_stage("input");
        print_manage_err(&err, mode.is_json());
        return err.exit_code;
    }
    if spec.prompt.is_none() && !spec.no_prompt {
        match read_optional_manage_start_stdin() {
            Ok(Some(body)) => spec.prompt = Some(body),
            Ok(None) => {}
            Err(err) => {
                print_manage_err(&err, mode.is_json());
                return err.exit_code;
            }
        }
    }
    if spec.subject.is_some() && spec.prompt.is_none() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "manage start: --subject requires a first prompt (--prompt or non-empty stdin)",
        )
        .with_stage("input");
        print_manage_err(&err, mode.is_json());
        return err.exit_code;
    }
    if wait_secs > 0 && spec.prompt.is_none() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "manage start: --wait requires a first prompt (--prompt or non-empty stdin)",
        )
        .with_stage("input");
        print_manage_err(&err, mode.is_json());
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };

    // Resolve relative `--cwd` against the caller's cwd (never daemon `/`), or default to
    // caller's cwd unless a Main Agent preset supplies its own `cwd`.
    if let Some(ref raw_cwd) = spec.cwd {
        let p = Path::new(raw_cwd);
        if !p.is_absolute() {
            if let Ok(cur) = std::env::current_dir() {
                spec.cwd = Some(cur.join(p).to_string_lossy().into_owned());
            }
        }
    } else {
        let preset_has_cwd = spec
            .preset
            .as_deref()
            .is_some_and(|p| preset_config_supplies_main_cwd(&paths, p));
        if !preset_has_cwd {
            if let Ok(cur) = std::env::current_dir() {
                spec.cwd = Some(cur.to_string_lossy().into_owned());
            }
        }
    }

    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };
    if let Err(err) =
        client.require_capability(capability::MANAGEMENT_START_RENAME_V1, "manage start")
    {
        print_manage_err(&err, mode.is_json());
        return err.exit_code;
    }

    let (dispatch_auth, grant_id_opt) = match authorize_cli_or_session(
        &mut client,
        ManageCliOperation::StartAgent { args: spec.clone() },
        false,
    ) {
        Ok(r) => r,
        Err(err) => {
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };
    let followup_auth = match &dispatch_auth {
        ManagementAuth::CliSession {
            session_id, caller, ..
        } => ManagementAuth::CliSession {
            session_id: session_id.clone(),
            passive: true,
            caller: caller.clone(),
        },
        _ => ManagementAuth::Cli {
            grant_id: grant_id_opt.clone().unwrap_or_default(),
        },
    };

    let op_id = format_id(IdKind::Operation, random_16());
    let params = StartAgentParams {
        operation_id: op_id.clone(),
        auth: dispatch_auth,
        args: spec,
    };
    let res: StartAgentResult = match client
        .call_with_timeout("start_agent", &params, MANAGE_START_IPC_TIMEOUT)
        .map_err(|e| attach_uncertain_manage_op(e, &op_id))
    {
        Ok(r) => r,
        Err(err) => {
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };

    if wait_secs == 0 {
        if let Some(ref stage_err) = res.initial_prompt_error {
            let stage_err = stage_err.clone().normalized();
            if mode.is_json() {
                let doc = json!({
                    "ok": false,
                    "data": res,
                    "error": stage_err,
                    "warnings": res.warnings,
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                eprintln!("{}", stage_err.cli_text());
            } else {
                println!("{}", format_start_agent_text(&res));
                eprintln!("{}", stage_err.cli_text());
            }
            return stage_err.exit_code;
        }
        if mode.is_json() {
            let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
            println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
        } else {
            println!("{}", format_start_agent_text(&res));
        }
        return 0;
    }

    // If Stage 3 first prompt definitely failed (not `DeliveryUnknown`), preserve the created
    // Main Agent identity and fail immediately without waiting.
    if let Some(ref stage_err) = res.initial_prompt_error {
        if stage_err.code != ErrorCode::DeliveryUnknown {
            let stage_err = stage_err.clone().normalized();
            if mode.is_body_only() {
                eprintln!("{}", stage_err.cli_text());
            } else if mode.is_json() {
                let doc = json!({
                    "ok": false,
                    "data": res,
                    "error": stage_err,
                    "warnings": res.warnings,
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                eprintln!("{}", stage_err.cli_text());
            } else {
                println!("{}", format_start_agent_text(&res));
                eprintln!("{}", stage_err.cli_text());
            }
            return stage_err.exit_code;
        }
    }

    let Some(ask_id) = res.initial_ask_id.clone().filter(|s| !s.is_empty()) else {
        let err = PatmatError::new(
            ErrorCode::NoReply,
            format!(
                "Started Main Agent {}, but no first prompt was admitted.",
                res.address
            ),
        )
        .with_stage("start_agent")
        .with_host(res.host.as_str())
        .with_target(&res.address)
        .with_operation_id(&res.operation_id)
        .with_recovery(ErrorRecovery::Terminal)
        .with_retry_safe(false);
        print_manage_err(&err, mode.is_json());
        return err.exit_code;
    };

    if mode == ResultOutputMode::Text {
        println!("{}", format_start_agent_text(&res));
        let _ = std::io::stdout().flush();
    }
    install_manage_wait_sigint();
    let get_params = ManageGetResultParams {
        auth: followup_auth,
        args: GetResultArgs {
            id: Some(ask_id.clone()),
            operation_id: None,
            child: None,
            turn: None,
            wait_seconds: wait_secs,
        },
    };
    let timeout = Duration::from_secs(wait_secs.saturating_add(RESULT_IPC_HEADROOM_SECS));
    match client.call_cancellable::<_, GetResultResult>(
        "get_result",
        &get_params,
        timeout,
        None,
        manage_interrupted,
    ) {
        CancellableCall::Ok(get_res) => emit_cli_get_result(&get_res, mode),
        CancellableCall::Err(err) => {
            let err = match res.initial_ask.as_ref() {
                Some(rec) => enrich_wait_error_for_known_ask(err, rec),
                None => err
                    .with_request_id(&ask_id)
                    .with_operation_id(&res.operation_id)
                    .with_host(res.host.as_str())
                    .with_target(&res.address)
                    .normalized(),
            };
            if mode.is_json() {
                let doc = json!({ "ok": false, "data": res, "error": err });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                eprintln!("{}", err.cli_text());
            } else {
                print_manage_err(&err, false);
            }
            err.exit_code
        }
        CancellableCall::Cancelled => {
            eprintln!(
                "patmat: interrupted while waiting for {ask_id}; Main Agent {} remains running. Run `patmat manage result {ask_id}` later to check.",
                res.address
            );
            130
        }
    }
}

fn run_manage_rename(args: &[String]) -> i32 {
    const RENAME_USAGE: &str =
        "usage: patmat manage rename <target> <new-full-name> [--name SHORT] [--json] [--help]";
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut target: Option<String> = None;
    let mut full_name: Option<String> = None;
    let mut short_name: Option<String> = None;
    let mut after_sep = false;

    let mut i = 0usize;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("rename");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--full-name" => {
                    let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                        let err = PatmatError::new(ErrorCode::Usage, "--full-name needs a value");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    };
                    full_name = Some(v.clone());
                    i += 2;
                    continue;
                }
                s if s.starts_with("--full-name=") => {
                    full_name = Some(s["--full-name=".len()..].to_string());
                    i += 1;
                    continue;
                }
                "--name" | "--short" => {
                    let flag = args[i].as_str();
                    let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                        let err =
                            PatmatError::new(ErrorCode::Usage, format!("{flag} needs a value"));
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    };
                    short_name = Some(v.clone());
                    i += 2;
                    continue;
                }
                s if s.starts_with("--name=") => {
                    short_name = Some(s["--name=".len()..].to_string());
                    i += 1;
                    continue;
                }
                s if s.starts_with("--short=") => {
                    short_name = Some(s["--short=".len()..].to_string());
                    i += 1;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage rename: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat manage rename --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if target.is_none() {
            target = Some(args[i].clone());
        } else if full_name.is_none() {
            full_name = Some(args[i].clone());
        } else {
            let err = PatmatError::new(ErrorCode::Usage, RENAME_USAGE);
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        i += 1;
    }

    let (Some(to), Some(new_full)) = (target, full_name) else {
        let err = PatmatError::new(ErrorCode::Usage, RENAME_USAGE);
        print_manage_err(&err, as_json);
        return err.exit_code;
    };
    if let Err(err) = parse_management_target(&to) {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    if let Err(err) =
        client.require_capability(capability::MANAGEMENT_START_RENAME_V1, "manage rename")
    {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }

    let rename_args = RenameAgentArgs {
        to,
        full_name: new_full,
        name: short_name,
    };
    let (auth, _) = match authorize_cli_or_session(
        &mut client,
        ManageCliOperation::RenameAgent {
            args: rename_args.clone(),
        },
        false,
    ) {
        Ok(r) => r,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };

    let op_id = format_id(IdKind::Operation, random_16());
    let params = RenameAgentParams {
        operation_id: op_id.clone(),
        auth,
        args: rename_args,
    };
    match client
        .call_with_timeout::<_, RenameAgentResult>(
            "rename_agent",
            &params,
            MANAGE_RENAME_IPC_TIMEOUT,
        )
        .map_err(|e| attach_uncertain_manage_op(e, &op_id))
    {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", format_rename_agent_text(&res));
            }
            0
        }
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_manage_close(args: &[String]) -> i32 {
    const CLOSE_USAGE: &str = "usage: patmat manage close <target> [--force --confirm-snapshot <cls_id>] [--json] [--help]";
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut target: Option<String> = None;
    let mut force = false;
    let mut confirm_snapshot_id: Option<String> = None;
    let mut after_sep = false;

    let mut i = 0usize;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("close");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--force" => {
                    force = true;
                    i += 1;
                    continue;
                }
                "--confirm-snapshot" | "--confirm-snapshot-id" => {
                    let flag = args[i].as_str();
                    let Some(v) = args.get(i + 1).filter(|s| !s.is_empty()) else {
                        let err =
                            PatmatError::new(ErrorCode::Usage, format!("{flag} needs a value"));
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    };
                    confirm_snapshot_id = Some(v.clone());
                    i += 2;
                    continue;
                }
                s if s.starts_with("--confirm-snapshot=") => {
                    confirm_snapshot_id = Some(s["--confirm-snapshot=".len()..].to_string());
                    i += 1;
                    continue;
                }
                s if s.starts_with("--confirm-snapshot-id=") => {
                    confirm_snapshot_id = Some(s["--confirm-snapshot-id=".len()..].to_string());
                    i += 1;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage close: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat manage close --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if target.is_none() {
            target = Some(args[i].clone());
        } else {
            let err = PatmatError::new(ErrorCode::Usage, CLOSE_USAGE);
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        i += 1;
    }

    let Some(to) = target.filter(|s| !s.trim().is_empty()) else {
        let err = PatmatError::new(ErrorCode::Usage, CLOSE_USAGE)
            .with_next_step("Run `patmat manage close --help` for usage.");
        print_manage_err(&err, as_json);
        return err.exit_code;
    };
    if let Err(err) = parse_management_target(&to) {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }
    if let Some(ref snap_id) = confirm_snapshot_id {
        if !is_id(IdKind::CloseSnapshot, snap_id.trim()) {
            let err = PatmatError::new(
                ErrorCode::InvalidId,
                "manage close --confirm-snapshot requires a daemon-issued cls_<32 hex> token.",
            )
            .with_stage("input");
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
        if !force {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                "manage close --confirm-snapshot requires --force.",
            )
            .with_stage("input");
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    if let Err(err) =
        client.require_capability(capability::MANAGEMENT_CLOSE_AGENT_V1, "manage close")
    {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }

    let close_args = CloseAgentArgs {
        to: to.trim().to_string(),
        force,
        confirm_snapshot_id: confirm_snapshot_id.map(|s| s.trim().to_string()),
    };
    let (auth, _) = match authorize_cli_or_session(
        &mut client,
        ManageCliOperation::CloseAgent {
            args: close_args.clone(),
        },
        false,
    ) {
        Ok(r) => r,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };

    let op_id = format_id(IdKind::Operation, random_16());
    let params = CloseAgentParams {
        operation_id: op_id.clone(),
        auth,
        args: close_args,
    };
    match client
        .call_with_timeout::<_, CloseAgentResult>("close_agent", &params, MANAGE_CLOSE_IPC_TIMEOUT)
        .map_err(|e| attach_uncertain_manage_control_op(e, &op_id, "close_agent"))
    {
        Ok(res) => match &res.error {
            None => {
                if as_json {
                    let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.render_text());
                    for w in &res.warnings {
                        eprintln!("patmat: warning: {w}");
                    }
                }
                0
            }
            Some(err) => {
                let err = err.clone().normalized();
                if as_json {
                    let doc = json!({ "ok": false, "data": res, "error": err });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.render_text());
                    for w in &res.warnings {
                        eprintln!("patmat: warning: {w}");
                    }
                    eprintln!("{}", err.cli_text());
                }
                err.exit_code
            }
        },
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_manage_dispatch(args: &[String], is_send: bool) -> i32 {
    let subcmd = if is_send { "send" } else { "ask" };
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut body_only = false;
    let mut subject: Option<String> = None;
    let mut wait_seconds: Option<u64> = None;
    let mut target: Option<String> = None;
    let mut after_sep = false;

    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help(subcmd);
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--body-only" => {
                    body_only = true;
                    i += 1;
                    continue;
                }
                "-s" | "--subject" => {
                    if i + 1 >= args.len() {
                        let err = PatmatError::new(ErrorCode::Usage, "-s/--subject needs a value");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    subject = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--wait" | "--timeout" => {
                    let flag = args[i].as_str();
                    if i + 1 >= args.len() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, format!("{flag} needs a value"));
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    match parse_wait_seconds(flag, &args[i + 1]) {
                        Ok(v) => wait_seconds = Some(v),
                        Err(err) => {
                            print_manage_err(&err, want_json_hint);
                            return err.exit_code;
                        }
                    }
                    i += 2;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage {subcmd}: unknown argument {other}"),
                    )
                    .with_next_step(format!("Run `patmat manage {subcmd} --help` for usage."));
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if target.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                format!(
                    "usage: patmat manage {subcmd} <target> [-s SUBJECT] [--wait SECONDS] [--body-only | --json] <<'EOF' ..."
                ),
            );
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        target = Some(args[i].clone());
        i += 1;
    }

    let mode = match ResultOutputMode::from_flags(as_json, body_only) {
        Ok(m) => m,
        Err(err) => {
            print_manage_err(&err, false);
            return err.exit_code;
        }
    };
    let wait_secs = wait_seconds.unwrap_or(0);
    if mode.is_body_only() && wait_secs == 0 {
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("manage {subcmd}: --body-only requires --wait SECONDS (with SECONDS > 0)"),
        )
        .with_stage("input");
        print_manage_err(&err, false);
        return err.exit_code;
    }

    let Some(to) = target else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!(
                "usage: patmat manage {subcmd} <target> [-s SUBJECT] [--wait SECONDS] [--body-only | --json] <<'EOF' ..."
            ),
        );
        print_manage_err(&err, mode.is_json());
        return err.exit_code;
    };
    if let Err(err) = parse_management_target(&to) {
        print_manage_err(&err, mode.is_json());
        return err.exit_code;
    }

    let body = match read_manage_stdin_body() {
        Ok(b) => b,
        Err(err) => {
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };
    if let Err(err) = normalize_body(&body) {
        print_manage_err(&err, mode.is_json());
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };

    let cli_op = if is_send {
        ManageCliOperation::SendMessage {
            args: SendMessageArgs {
                to: to.clone(),
                subject: subject.clone(),
                body: body.clone(),
            },
        }
    } else {
        ManageCliOperation::Ask {
            args: AskArgs {
                to: to.clone(),
                subject: subject.clone(),
                body: body.clone(),
                replace: false,
                replace_id: None,
            },
        }
    };
    let (dispatch_auth, grant_id_opt) = match authorize_cli_or_session(&mut client, cli_op, false) {
        Ok(r) => r,
        Err(err) => {
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };
    let followup_auth = match &dispatch_auth {
        ManagementAuth::CliSession {
            session_id, caller, ..
        } => ManagementAuth::CliSession {
            session_id: session_id.clone(),
            passive: true,
            caller: caller.clone(),
        },
        _ => ManagementAuth::Cli {
            grant_id: grant_id_opt.clone().unwrap_or_default(),
        },
    };

    let op_id = format_id(IdKind::Operation, random_16());
    let call_res: Result<AskResult, PatmatError> = if is_send {
        let params = SendMessageParams {
            operation_id: op_id.clone(),
            auth: dispatch_auth,
            args: SendMessageArgs { to, subject, body },
        };
        client
            .call_with_timeout("send_message", &params, MANAGE_ASK_IPC_TIMEOUT)
            .map_err(|e| attach_uncertain_manage_op(e, &op_id))
    } else {
        let params = AskAgentParams {
            operation_id: op_id.clone(),
            auth: dispatch_auth,
            args: AskArgs {
                to,
                subject,
                body,
                replace: false,
                replace_id: None,
            },
        };
        client
            .call_with_timeout("ask_agent", &params, MANAGE_ASK_IPC_TIMEOUT)
            .map_err(|e| attach_uncertain_manage_op(e, &op_id))
    };

    let ask_res: AskResult = match call_res {
        Ok(r) => r,
        Err(err) => {
            let err = err.normalized();
            let durable_record = if mode.is_json() {
                durable_ask_lookup_args(&err).and_then(|lookup_args| {
                    let get_params = ManageGetResultParams {
                        auth: followup_auth.clone(),
                        args: lookup_args,
                    };
                    client
                        .call_with_timeout::<_, GetResultResult>(
                            "get_result",
                            &get_params,
                            Duration::from_secs(RESULT_IPC_HEADROOM_SECS),
                        )
                        .ok()
                        .map(|res| res.record)
                })
            } else {
                None
            };
            if let Some(record) = durable_record {
                let doc = json!({ "ok": false, "data": record, "error": err });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                eprintln!("{}", err.cli_text());
            } else {
                print_manage_err(&err, mode.is_json());
            }
            return err.exit_code;
        }
    };

    let confirm_line = if is_send {
        format_manage_send_line(&ask_res)
    } else {
        format_manage_ask_line(&ask_res)
    };

    if wait_secs == 0 {
        if mode.is_json() {
            let doc = json!({ "ok": true, "data": ask_res.record, "warnings": [] });
            println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
        } else {
            println!("{confirm_line}");
        }
        return 0;
    }

    let ask_id = ask_res.record.id.clone();
    if mode == ResultOutputMode::Text {
        println!("{confirm_line}");
        let _ = std::io::stdout().flush();
    }
    install_manage_wait_sigint();
    let get_params = ManageGetResultParams {
        auth: followup_auth,
        args: GetResultArgs {
            id: Some(ask_id.clone()),
            operation_id: None,
            child: None,
            turn: None,
            wait_seconds: wait_secs,
        },
    };
    let timeout = Duration::from_secs(wait_secs.saturating_add(RESULT_IPC_HEADROOM_SECS));
    match client.call_cancellable::<_, GetResultResult>(
        "get_result",
        &get_params,
        timeout,
        None,
        manage_interrupted,
    ) {
        CancellableCall::Ok(res) => emit_cli_get_result(&res, mode),
        CancellableCall::Err(err) => {
            let err = enrich_wait_error_for_known_ask(err, &ask_res.record);
            if mode.is_json() {
                let doc = json!({ "ok": false, "data": ask_res.record, "error": err });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                eprintln!("{}", err.cli_text());
            } else {
                print_manage_err(&err, false);
            }
            err.exit_code
        }
        CancellableCall::Cancelled => {
            eprintln!(
                "patmat: interrupted while waiting for {ask_id}; the task remains open. Run `patmat manage result {ask_id}` later to check."
            );
            130
        }
    }
}

fn run_manage_tasks(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut passive = false;
    let mut filter = ListTasksArgs::default();
    let mut after_sep = false;

    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("tasks");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--poll" => {
                    passive = true;
                    i += 1;
                    continue;
                }
                "--project" => {
                    if i + 1 >= args.len() {
                        let err = PatmatError::new(ErrorCode::Usage, "--project needs a value");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    filter.project = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--agent" => {
                    if i + 1 >= args.len() {
                        let err = PatmatError::new(ErrorCode::Usage, "--agent needs a value");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    filter.agent = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--status" => {
                    if i + 1 >= args.len() {
                        let err = PatmatError::new(ErrorCode::Usage, "--status needs a value");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    filter.status = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--kind" => {
                    if i + 1 >= args.len() {
                        let err = PatmatError::new(ErrorCode::Usage, "--kind needs a value");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    filter.kind = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--since" => {
                    if i + 1 >= args.len() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, "--since needs a UTC ms timestamp");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    match args[i + 1].parse::<i64>() {
                        Ok(ms) => filter.since_ms = Some(ms),
                        Err(_) => {
                            let err = PatmatError::new(
                                ErrorCode::InvalidArgument,
                                format!("--since expects a UTC ms integer, got: {}", args[i + 1]),
                            );
                            print_manage_err(&err, want_json_hint);
                            return err.exit_code;
                        }
                    }
                    i += 2;
                    continue;
                }
                "--until" => {
                    if i + 1 >= args.len() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, "--until needs a UTC ms timestamp");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    match args[i + 1].parse::<i64>() {
                        Ok(ms) => filter.until_ms = Some(ms),
                        Err(_) => {
                            let err = PatmatError::new(
                                ErrorCode::InvalidArgument,
                                format!("--until expects a UTC ms integer, got: {}", args[i + 1]),
                            );
                            print_manage_err(&err, want_json_hint);
                            return err.exit_code;
                        }
                    }
                    i += 2;
                    continue;
                }
                "--limit" => {
                    if i + 1 >= args.len() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, "--limit needs a positive integer");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    match args[i + 1].parse::<usize>() {
                        Ok(n) if n > 0 => filter.limit = Some(n),
                        _ => {
                            let err = PatmatError::new(
                                ErrorCode::InvalidArgument,
                                format!("--limit expects an integer >= 1, got: {}", args[i + 1]),
                            );
                            print_manage_err(&err, want_json_hint);
                            return err.exit_code;
                        }
                    }
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("manage tasks: unknown argument {}", args[i]),
        )
        .with_next_step("Run `patmat manage tasks --help` for usage.");
        print_manage_err(&err, want_json_hint);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let (auth, _) = match authorize_cli_or_session(
        &mut client,
        ManageCliOperation::ListTasks {
            args: filter.clone(),
        },
        passive,
    ) {
        Ok(a) => a,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };

    let params = ListTasksParams { auth, args: filter };
    match client.call_with_timeout::<_, ListTasksResult>(
        "list_tasks",
        &params,
        MANAGE_WHO_IPC_TIMEOUT,
    ) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", format_list_tasks_text(&res));
            }
            0
        }
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_manage_result(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut body_only = false;
    let mut passive = false;
    let mut id: Option<String> = None;
    let mut operation_id: Option<String> = None;
    let mut wait_seconds: Option<u64> = None;
    let mut after_sep = false;

    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("result");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--body-only" => {
                    body_only = true;
                    i += 1;
                    continue;
                }
                "--poll" => {
                    passive = true;
                    i += 1;
                    continue;
                }
                "--operation" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err = PatmatError::new(ErrorCode::Usage, "--operation needs a value");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    operation_id = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--wait" | "--timeout" => {
                    let flag = args[i].as_str();
                    if i + 1 >= args.len() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, format!("{flag} needs a value"));
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    match parse_wait_seconds(flag, &args[i + 1]) {
                        Ok(v) => wait_seconds = Some(v),
                        Err(err) => {
                            print_manage_err(&err, want_json_hint);
                            return err.exit_code;
                        }
                    }
                    i += 2;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage result: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat manage result --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if id.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                format!("manage result: unexpected argument {}", args[i]),
            );
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        id = Some(args[i].clone());
        i += 1;
    }

    let mode = match ResultOutputMode::from_flags(as_json, body_only) {
        Ok(m) => m,
        Err(err) => {
            print_manage_err(&err, false);
            return err.exit_code;
        }
    };

    let summary = match (id.as_deref(), operation_id.as_deref()) {
        (Some(req_id), None) => {
            if let Err(err) = validate_opaque_id(req_id) {
                print_manage_err(&err, mode.is_json());
                return err.exit_code;
            }
            req_id.to_string()
        }
        (None, Some(op_id)) => {
            if !is_id(IdKind::Operation, op_id) {
                let err = PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid operation_id: {op_id}"),
                );
                print_manage_err(&err, mode.is_json());
                return err.exit_code;
            }
            op_id.to_string()
        }
        (Some(_), Some(_)) => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "manage result: specify either <id> or --operation <operation_id>, not both",
            );
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
        (None, None) => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat manage result <id> [--wait SECONDS] [--body-only | --json] (or: --operation <operation_id>)",
            );
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };

    let get_args = GetResultArgs {
        id,
        operation_id,
        child: None,
        turn: None,
        wait_seconds: wait_seconds.unwrap_or(0),
    };

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };
    let (auth, _) = match authorize_cli_or_session(
        &mut client,
        ManageCliOperation::Result {
            args: get_args.clone(),
        },
        passive,
    ) {
        Ok(r) => r,
        Err(err) => {
            print_manage_err(&err, mode.is_json());
            return err.exit_code;
        }
    };

    if get_args.wait_seconds > 0 {
        install_manage_wait_sigint();
    }
    let timeout = Duration::from_secs(
        get_args
            .wait_seconds
            .saturating_add(RESULT_IPC_HEADROOM_SECS),
    );
    let params = ManageGetResultParams {
        auth,
        args: get_args,
    };
    match client.call_cancellable::<_, GetResultResult>(
        "get_result",
        &params,
        timeout,
        None,
        manage_interrupted,
    ) {
        CancellableCall::Ok(res) => emit_cli_get_result(&res, mode),
        CancellableCall::Err(err) => {
            print_manage_err(&err, mode.is_json());
            err.exit_code
        }
        CancellableCall::Cancelled => {
            eprintln!(
                "patmat: interrupted while waiting for {summary}; the ask remains open. Run `patmat manage result {summary}` later to check."
            );
            130
        }
    }
}

fn run_manage_pair(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut client_id: Option<String> = None;
    let mut app_path: Option<String> = None;
    let mut scope = ManagementScope::LegacyBasic;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("pair");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--app" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, "--app needs an absolute path");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    app_path = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--scope" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "--scope needs `legacy_basic` or `full`",
                        );
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    scope = match args[i + 1].as_str() {
                        "legacy_basic" | "legacy" => ManagementScope::LegacyBasic,
                        "full" => ManagementScope::Full,
                        other => {
                            let err = PatmatError::new(
                                ErrorCode::InvalidArgument,
                                format!("invalid --scope {other}; expected legacy_basic or full"),
                            );
                            print_manage_err(&err, want_json_hint);
                            return err.exit_code;
                        }
                    };
                    i += 2;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage pair: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat manage pair --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if client_id.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                format!("manage pair: unexpected argument {}", args[i]),
            );
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        client_id = Some(args[i].clone());
        i += 1;
    }
    let (Some(client_id), Some(app_path)) = (client_id, app_path) else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat manage pair <antigravity-desktop|codex-desktop|deepseek-desktop|claude-desktop> --app <absolute-app-bundle-path> [--scope legacy_basic|full] [--json]",
        );
        print_manage_err(&err, as_json);
        return err.exit_code;
    };
    if desktop_display_name(&client_id).is_none() {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "unknown desktop client {client_id}; expected one of: antigravity-desktop, codex-desktop, deepseek-desktop, claude-desktop"
            ),
        );
        print_manage_err(&err, as_json);
        return err.exit_code;
    }

    let pair_args = ManagePairArgs {
        client_id,
        app_path,
        scope,
    };

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let auth_res = match authorize_cli_on_connection(
        &mut client,
        ManageCliOperation::Pair {
            args: pair_args.clone(),
        },
    ) {
        Ok(r) => r,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let Some(grant_id) = auth_res.grant_id else {
        let err = PatmatError::new(ErrorCode::AuthDenied, "daemon returned no CLI grant");
        print_manage_err(&err, as_json);
        return err.exit_code;
    };

    let op_id = format_id(IdKind::Operation, random_16());
    let params = ManagePairParams {
        operation_id: op_id,
        auth: ManagementAuth::Cli { grant_id },
        args: pair_args,
    };
    match client.call_with_timeout::<_, ManagePairResult>(
        "manage_pair",
        &params,
        MANAGE_ADMIN_IPC_TIMEOUT,
    ) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": [] });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!(
                    "Paired {} ({}) -> {}\nCredential stored privately at {}\n\nRegistration snippet (no secret included):\n{}\n\nNext step: {}",
                    res.display_name,
                    res.client_id,
                    res.app_path,
                    res.credential_path,
                    res.registration_snippet,
                    res.restart_instructions
                );
            }
            0
        }
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_manage_upgrade(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut client_id: Option<String> = None;
    let mut after_sep = false;
    for a in args {
        if !after_sep {
            match a.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("upgrade");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage upgrade: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat manage upgrade --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if client_id.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                format!("manage upgrade: unexpected argument {a}"),
            );
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        client_id = Some(a.to_string());
    }
    let Some(client_id) = client_id else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat manage upgrade <antigravity-desktop|codex-desktop|deepseek-desktop|claude-desktop> [--json]",
        );
        print_manage_err(&err, as_json);
        return err.exit_code;
    };
    if desktop_display_name(&client_id).is_none() {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "unknown desktop client {client_id}; expected one of: antigravity-desktop, codex-desktop, deepseek-desktop, claude-desktop"
            ),
        );
        print_manage_err(&err, as_json);
        return err.exit_code;
    }

    let upgrade_args = ManageUpgradeArgs { client_id };
    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    // ADR 0005 / AC2 / AC3: `upgrade` ALWAYS requires independent per-operation local user auth.
    let auth_res = match authorize_cli_on_connection(
        &mut client,
        ManageCliOperation::Upgrade {
            args: upgrade_args.clone(),
        },
    ) {
        Ok(r) => r,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let Some(grant_id) = auth_res.grant_id else {
        let err = PatmatError::new(ErrorCode::AuthDenied, "daemon returned no CLI grant");
        print_manage_err(&err, as_json);
        return err.exit_code;
    };

    let op_id = format_id(IdKind::Operation, random_16());
    let params = ManageUpgradeParams {
        operation_id: op_id,
        auth: ManagementAuth::Cli { grant_id },
        args: upgrade_args,
    };
    match client.call_with_timeout::<_, ManageUpgradeResult>(
        "manage_upgrade",
        &params,
        MANAGE_ADMIN_IPC_TIMEOUT,
    ) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": [] });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!(
                    "Upgraded {} ({}) scope {} -> {} (disconnected {} pre-upgrade connection(s)).",
                    res.display_name,
                    res.client_id,
                    res.previous_scope.as_str(),
                    res.management_scope.as_str(),
                    res.disconnected_connections,
                );
            }
            0
        }
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

/// Pair one desktop management client through the daemon's OS-native authentication & bundle
/// inspection flow (reused by `patmat install --desktop <id>`; Issue #49 AC2).
pub(crate) fn pair_desktop_client_via_daemon(
    client_id: &str,
    app_path: &str,
    scope: ManagementScope,
) -> Result<ManagePairResult, PatmatError> {
    let pair_args = ManagePairArgs {
        client_id: client_id.to_string(),
        app_path: app_path.to_string(),
        scope,
    };
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageCli)?;
    let auth_res = authorize_cli_on_connection(
        &mut client,
        ManageCliOperation::Pair {
            args: pair_args.clone(),
        },
    )?;
    let Some(grant_id) = auth_res.grant_id else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "daemon returned no CLI grant",
        ));
    };
    let params = ManagePairParams {
        operation_id: format_id(IdKind::Operation, random_16()),
        auth: ManagementAuth::Cli { grant_id },
        args: pair_args,
    };
    client.call_with_timeout::<_, ManagePairResult>(
        "manage_pair",
        &params,
        MANAGE_ADMIN_IPC_TIMEOUT,
    )
}

/// Explicitly upgrade an existing legacy desktop pairing to Phase 3 full scope via independent
/// per-operation OS-native authentication (reused by `patmat install --desktop <id> --desktop-scope full`).
pub(crate) fn upgrade_desktop_client_via_daemon(
    client_id: &str,
) -> Result<ManageUpgradeResult, PatmatError> {
    let upgrade_args = ManageUpgradeArgs {
        client_id: client_id.to_string(),
    };
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, ClientKind::ManageCli)?;
    let auth_res = authorize_cli_on_connection(
        &mut client,
        ManageCliOperation::Upgrade {
            args: upgrade_args.clone(),
        },
    )?;
    let Some(grant_id) = auth_res.grant_id else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "daemon returned no CLI grant",
        ));
    };
    let params = ManageUpgradeParams {
        operation_id: format_id(IdKind::Operation, random_16()),
        auth: ManagementAuth::Cli { grant_id },
        args: upgrade_args,
    };
    client.call_with_timeout::<_, ManageUpgradeResult>(
        "manage_upgrade",
        &params,
        MANAGE_ADMIN_IPC_TIMEOUT,
    )
}

fn run_manage_connections(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut passive = false;
    let mut after_sep = false;
    for a in args {
        if !after_sep {
            match a.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("connections");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                "--poll" => {
                    passive = true;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("manage connections: unknown argument {a}"),
        )
        .with_next_step("Run `patmat manage connections --help` for usage.");
        print_manage_err(&err, want_json_hint);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let (auth, _) =
        match authorize_cli_or_session(&mut client, ManageCliOperation::Connections, passive) {
            Ok(r) => r,
            Err(err) => {
                print_manage_err(&err, as_json);
                return err.exit_code;
            }
        };

    let params = ManageConnectionsParams { auth };
    match client.call_with_timeout::<_, ManageConnectionsResult>(
        "manage_connections",
        &params,
        MANAGE_ADMIN_IPC_TIMEOUT,
    ) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": [] });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else if res.clients.is_empty() {
                println!("No paired desktop management clients.");
            } else {
                for c in &res.clients {
                    let state = if c.revoked_at.is_some() {
                        "revoked"
                    } else {
                        "paired"
                    };
                    let app = c.app_path.as_deref().unwrap_or("(unknown)");
                    println!(
                        "{} ({})  state={}  scope={}  active_connections={}  app={}",
                        c.client_id,
                        c.display_name,
                        state,
                        c.management_scope.as_str(),
                        c.active_connections,
                        app
                    );
                }
            }
            0
        }
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_manage_session(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_manage_help("session");
        return 0;
    }
    let sub = args[0].as_str();
    let mut as_json = false;
    let mut after_sep = false;
    for a in &args[1..] {
        if !after_sep {
            match a.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("session");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("manage session {sub}: unknown argument {a}"),
        );
        print_manage_err(&err, want_json_hint);
        return err.exit_code;
    }
    if !matches!(sub, "start" | "status" | "stop") {
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("manage session: unknown subcommand {sub} (expected start, status, stop)"),
        );
        print_manage_err(&err, as_json);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let tty_path = probe_client_tty();
    let caller = collect_manage_cli_caller_claims();
    let (params, timeout) = match sub {
        "start" => (
            ManageAuthorizeParams::CliSessionStart { tty_path, caller },
            AUTH_IPC_TIMEOUT,
        ),
        "status" => (
            ManageAuthorizeParams::CliSessionStatus { tty_path, caller },
            MANAGE_ADMIN_IPC_TIMEOUT,
        ),
        "stop" => (
            ManageAuthorizeParams::CliSessionStop {
                session_id: None,
                tty_path,
            },
            MANAGE_ADMIN_IPC_TIMEOUT,
        ),
        _ => unreachable!(),
    };
    match client.call_with_timeout::<_, ManageAuthorizeResult>("manage_authorize", &params, timeout)
    {
        Ok(res) => {
            let info = res.cli_session.unwrap_or_default();
            if as_json {
                let doc = json!({ "ok": true, "data": info, "warnings": [] });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else if info.active {
                let rem = info
                    .idle_remaining_ms
                    .map(format_elapsed_compact)
                    .unwrap_or_else(|| "15m".to_string());
                println!(
                    "CLI management session active ({})  pid={}  idle_remaining={}  (pair/upgrade/revoke still require separate local auth).",
                    info.session_id.as_deref().unwrap_or("-"),
                    info.bound_pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    rem
                );
            } else {
                println!(
                    "CLI management session inactive (reason={}, binding_available={}).",
                    info.status_reason.as_deref().unwrap_or("inactive"),
                    info.binding_available
                );
            }
            0
        }
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_manage_desktop_plan(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut home_override: Option<PathBuf> = None;
    let mut apps_dirs: Vec<PathBuf> = Vec::new();
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("desktop-plan");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--home" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err = PatmatError::new(ErrorCode::Usage, "--home needs a directory");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    home_override = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                    continue;
                }
                "--applications-dir" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "--applications-dir needs a directory",
                        );
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    apps_dirs.push(PathBuf::from(&args[i + 1]));
                    i += 2;
                    continue;
                }
                other => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage desktop-plan: unknown argument {other}"),
                    );
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
            }
        }
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("manage desktop-plan: unexpected argument {}", args[i]),
        );
        print_manage_err(&err, want_json_hint);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let home_dir = home_override
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/"));
    if apps_dirs.is_empty() {
        #[cfg(feature = "test-support")]
        if paths.test_mode {
            if let Ok(raw) = std::env::var("PATMAT_DESKTOP_APPS_DIR") {
                if !raw.is_empty() {
                    apps_dirs.push(PathBuf::from(raw));
                }
            } else {
                apps_dirs.push(home_dir.join("Applications"));
            }
        }
        if apps_dirs.is_empty() {
            apps_dirs.push(PathBuf::from("/Applications"));
            apps_dirs.push(home_dir.join("Applications"));
        }
    }

    let trusted_executable = resolve_trusted_patmat_identity()
        .map(|t| t.canonical_executable)
        .or_else(|_| {
            std::env::current_exe()
                .and_then(fs::canonicalize)
                .map_err(|e| {
                    PatmatError::new(
                        ErrorCode::InternalError,
                        format!("cannot resolve patmat-rs executable: {e}"),
                    )
                })
        });
    let trusted_executable = match trusted_executable {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };

    let mut pairings = std::collections::HashMap::new();
    if let Ok(rows) = patmat_store::inspect_management_clients_readonly(&paths.state_dir) {
        for (rec, active_connections) in rows {
            let parsed =
                serde_json::from_str::<OriginRequirementRecord>(&rec.origin_requirement).ok();
            let app_path = parsed.as_ref().map(|o| o.app_path.clone());
            let management_scope = parsed
                .as_ref()
                .map(|o| o.management_scope)
                .unwrap_or(ManagementScope::LegacyBasic);
            let scope_upgraded_at = parsed.as_ref().and_then(|o| o.scope_upgraded_at);
            pairings.insert(
                rec.client_id.clone(),
                DesktopPairingSnapshot {
                    app_path,
                    paired_at: rec.paired_at,
                    revoked_at: rec.revoked_at,
                    last_used_at: rec.last_used_at,
                    active_connections,
                    management_scope,
                    scope_upgraded_at,
                    provenance_ambiguous: rec.client_id == "deepseek-desktop",
                    ambiguity_reason: None,
                },
            );
        }
    }

    #[allow(unused_mut)]
    let mut isolation_overrides: std::collections::HashMap<String, IsolationProofResult> =
        std::collections::HashMap::new();
    #[cfg(feature = "test-support")]
    if paths.test_mode {
        let ov_path = paths.state_dir.join("test_isolation_overrides.json");
        if let Ok(raw) = fs::read_to_string(&ov_path) {
            if let Ok(parsed) = serde_json::from_str::<
                std::collections::HashMap<String, IsolationProofResult>,
            >(&raw)
            {
                isolation_overrides = parsed;
            }
        }
    }

    let report = build_desktop_plan(&DesktopPlanContext {
        home_dir,
        applications_dirs: apps_dirs,
        trusted_executable,
        pairings,
        isolation_overrides,
    });

    if as_json {
        let doc = json!({ "ok": true, "data": report, "warnings": [] });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
    } else {
        println!("{}", format_desktop_plan_text(&report));
    }
    0
}

fn run_manage_revoke(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut client_id: Option<String> = None;
    let mut after_sep = false;
    for a in args {
        if !after_sep {
            match a.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("revoke");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage revoke: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat manage revoke --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if client_id.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                format!("manage revoke: unexpected argument {a}"),
            );
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        client_id = Some(a.to_string());
    }
    let Some(client_id) = client_id else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat manage revoke <client-id> [--json]",
        );
        print_manage_err(&err, as_json);
        return err.exit_code;
    };

    let revoke_args = ManageRevokeArgs { client_id };

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let auth_res = match authorize_cli_on_connection(
        &mut client,
        ManageCliOperation::Revoke {
            args: revoke_args.clone(),
        },
    ) {
        Ok(r) => r,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let Some(grant_id) = auth_res.grant_id else {
        let err = PatmatError::new(ErrorCode::AuthDenied, "daemon returned no CLI grant");
        print_manage_err(&err, as_json);
        return err.exit_code;
    };

    let op_id = format_id(IdKind::Operation, random_16());
    let params = ManageRevokeParams {
        operation_id: op_id,
        auth: ManagementAuth::Cli { grant_id },
        args: revoke_args,
    };
    match client.call_with_timeout::<_, ManageRevokeResult>(
        "manage_revoke",
        &params,
        MANAGE_ADMIN_IPC_TIMEOUT,
    ) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": [] });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                if res.cancelled_tasks > 0 {
                    println!(
                        "Revoked {} (disconnected {} active connection(s), credential_removed={}, cancelled_tasks={}).",
                        res.client_id,
                        res.disconnected_connections,
                        res.credential_removed,
                        res.cancelled_tasks
                    );
                } else {
                    println!(
                        "Revoked {} (disconnected {} active connection(s), credential_removed={}).",
                        res.client_id, res.disconnected_connections, res.credential_removed
                    );
                }
            }
            0
        }
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_manage_cancel(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut id: Option<String> = None;
    let mut operation_id: Option<String> = None;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_manage_help("cancel");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--operation" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err = PatmatError::new(ErrorCode::Usage, "--operation needs a value");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    if operation_id.is_some() {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "manage cancel: duplicate --operation flag",
                        );
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    operation_id = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage cancel: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat manage cancel --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if id.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat manage cancel <id> [--json] | patmat manage cancel --operation <op_id> [--json]",
            );
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        id = Some(args[i].clone());
        i += 1;
    }

    match (id.as_deref(), operation_id.as_deref()) {
        (Some(req_id), None) => {
            if let Err(err) = validate_opaque_id(req_id) {
                print_manage_err(&err, as_json);
                return err.exit_code;
            }
        }
        (None, Some(op_id)) => {
            if !is_id(IdKind::Operation, op_id) {
                let err = PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("manage cancel: invalid operation_id {op_id}"),
                )
                .with_stage("input");
                print_manage_err(&err, as_json);
                return err.exit_code;
            }
        }
        (Some(_), Some(_)) => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "manage cancel: specify either <id> or --operation <op_id>, not both",
            );
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
        (None, None) => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat manage cancel <id> [--json] | patmat manage cancel --operation <op_id> [--json]",
            );
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    }

    let cancel_args = CancelTaskArgs { id, operation_id };
    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    if let Err(err) = client.require_capability(capability::QUEUE_CONTROL_V1, "manage cancel") {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }
    let (auth, _) = match authorize_cli_or_session(
        &mut client,
        ManageCliOperation::CancelTask {
            args: cancel_args.clone(),
        },
        false,
    ) {
        Ok(r) => r,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };

    let op_id = format_id(IdKind::Operation, random_16());
    let params = ManageCancelTaskParams {
        operation_id: op_id.clone(),
        auth,
        args: cancel_args,
    };
    match client
        .call_with_timeout::<_, CancelTaskResult>("cancel_task", &params, MANAGE_ADMIN_IPC_TIMEOUT)
        .map_err(|err| attach_uncertain_manage_op(err, &op_id))
    {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": [] });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", res.cli_line());
            }
            0
        }
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn parse_resolve_delivery_action_cli(raw: &str) -> Option<ResolveDeliveryAction> {
    match raw {
        "confirm-received" | "confirm_received" => Some(ResolveDeliveryAction::ConfirmReceived),
        "abandon" => Some(ResolveDeliveryAction::Abandon),
        "redispatch" | "re-dispatch" => Some(ResolveDeliveryAction::Redispatch),
        _ => None,
    }
}

fn run_manage_resolve_delivery(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let mut as_json = false;
    let mut id: Option<String> = None;
    let mut operation_id: Option<String> = None;
    let mut action: Option<ResolveDeliveryAction> = None;
    let mut confirm_not_received = false;
    let mut user_confirmed = false;
    let mut note: Option<String> = None;
    let mut after_dd = false;
    let mut i = 0;

    while i < args.len() {
        if !after_dd {
            match args[i].as_str() {
                "-h" | "--help" => {
                    print_manage_help("resolve-delivery");
                    return 0;
                }
                "--" => {
                    after_dd = true;
                    i += 1;
                    continue;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--operation" => {
                    if i + 1 >= args.len() {
                        let err = PatmatError::new(ErrorCode::Usage, "--operation needs a value");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    if operation_id.is_some() {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "manage resolve-delivery: duplicate --operation flag",
                        );
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    operation_id = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--action" => {
                    if i + 1 >= args.len() {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "--action needs a value (confirm-received, abandon, or redispatch)",
                        );
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    if action.is_some() {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "manage resolve-delivery: duplicate --action flag",
                        );
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    let Some(parsed_act) = parse_resolve_delivery_action_cli(&args[i + 1]) else {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            format!(
                                "manage resolve-delivery: invalid --action {:?} (expected confirm-received, abandon, or redispatch)",
                                args[i + 1]
                            ),
                        );
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    };
                    action = Some(parsed_act);
                    i += 2;
                    continue;
                }
                "--confirm-not-received" => {
                    confirm_not_received = true;
                    i += 1;
                    continue;
                }
                "--confirm-redispatch" | "--user-confirmed" => {
                    user_confirmed = true;
                    i += 1;
                    continue;
                }
                "--note" => {
                    if i + 1 >= args.len() {
                        let err = PatmatError::new(ErrorCode::Usage, "--note needs a value");
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    if note.is_some() {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "manage resolve-delivery: duplicate --note flag",
                        );
                        print_manage_err(&err, want_json_hint);
                        return err.exit_code;
                    }
                    note = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("manage resolve-delivery: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat manage resolve-delivery --help` for usage.");
                    print_manage_err(&err, want_json_hint);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if id.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat manage resolve-delivery <id> --action <confirm-received|abandon|redispatch> [options]",
            );
            print_manage_err(&err, want_json_hint);
            return err.exit_code;
        }
        id = Some(args[i].clone());
        i += 1;
    }

    let Some(action) = action else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "manage resolve-delivery requires --action <confirm-received|abandon|redispatch>",
        )
        .with_next_step("Run `patmat manage resolve-delivery --help` for usage.");
        print_manage_err(&err, as_json);
        return err.exit_code;
    };

    match (id.as_deref(), operation_id.as_deref()) {
        (Some(req_id), None) => {
            if let Err(err) = validate_opaque_id(req_id) {
                print_manage_err(&err, as_json);
                return err.exit_code;
            }
        }
        (None, Some(op_id)) => {
            if !is_id(IdKind::Operation, op_id) {
                let err = PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("manage resolve-delivery: invalid operation_id {op_id}"),
                )
                .with_stage("input");
                print_manage_err(&err, as_json);
                return err.exit_code;
            }
        }
        (Some(_), Some(_)) => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "manage resolve-delivery: specify either <id> or --operation <op_id>, not both",
            );
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
        (None, None) => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat manage resolve-delivery <id> --action <confirm-received|abandon|redispatch> [options]",
            );
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    }

    let clean_note = match note.as_deref() {
        Some(raw) => match sanitize_single_line(raw) {
            Ok(cleaned) => {
                if cleaned.len() > 256 {
                    let err = PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "manage resolve-delivery: --note exceeds 256 bytes",
                    )
                    .with_stage("input");
                    print_manage_err(&err, as_json);
                    return err.exit_code;
                }
                if cleaned.is_empty() {
                    None
                } else {
                    Some(cleaned)
                }
            }
            Err(err) => {
                let err = err.with_stage("input");
                print_manage_err(&err, as_json);
                return err.exit_code;
            }
        },
        None => None,
    };

    let resolve_args = ResolveDeliveryArgs {
        id,
        operation_id,
        action,
        confirm_not_received,
        user_confirmed,
        note: clean_note,
    };

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::ManageCli) {
        Ok(c) => c,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };
    if let Err(err) =
        client.require_capability(capability::DELIVERY_RECOVERY_V1, "manage resolve-delivery")
    {
        print_manage_err(&err, as_json);
        return err.exit_code;
    }
    let (auth, _) = match authorize_cli_or_session(
        &mut client,
        ManageCliOperation::ResolveDelivery {
            args: resolve_args.clone(),
        },
        false,
    ) {
        Ok(r) => r,
        Err(err) => {
            print_manage_err(&err, as_json);
            return err.exit_code;
        }
    };

    let op_id = format_id(IdKind::Operation, random_16());
    let params = ManageResolveDeliveryParams {
        operation_id: op_id.clone(),
        auth,
        args: resolve_args,
    };
    match client
        .call_with_timeout::<_, ResolveDeliveryResult>(
            "resolve_delivery",
            &params,
            MANAGE_ADMIN_IPC_TIMEOUT,
        )
        .map_err(|err| attach_uncertain_manage_op(err, &op_id))
    {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", res.cli_line());
                for w in &res.warnings {
                    eprintln!("warning: {w}");
                }
            }
            0
        }
        Err(err) => {
            print_manage_err(&err, as_json);
            err.exit_code
        }
    }
}

fn format_agent_entry_line(a: &patmat_proto::ManagementAgentEntry) -> String {
    let short_part = a
        .short
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| format!(" \"{s}\""))
        .unwrap_or_default();
    let inst_part = a
        .instance_id
        .as_deref()
        .map(|id| format!(" instance:{id}"))
        .unwrap_or_else(|| " [unverified]".to_string());
    let parent_part = if a.agent_role == "sub_agent" {
        let parent_ref = a
            .parent_address
            .as_deref()
            .or(a.parent_pane_id.as_deref())
            .or(a.parent_instance_id.as_deref())
            .unwrap_or("parent");
        format!(" [sub_agent of {parent_ref}]")
    } else if !a.child_instance_ids.is_empty() {
        format!(" [main, {} sub-agent(s)]", a.child_instance_ids.len())
    } else {
        " [main]".to_string()
    };
    let role_part = a
        .role
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|r| format!(" role:{r}"))
        .unwrap_or_default();
    let task_part = a
        .current_task
        .as_deref()
        .or(a.doing.as_deref())
        .filter(|s| !s.is_empty())
        .map(|t| format!(" task:{t}"))
        .unwrap_or_default();
    let turn_part = a
        .turn
        .map(|t| match a.turn_state {
            Some(ts) => format!(" T{t}({})", ts.as_str()),
            None => format!(" T{t}"),
        })
        .unwrap_or_default();
    let elapsed_part = a
        .elapsed_ms
        .map(|ms| format!(" elapsed:{}", format_elapsed_compact(ms)))
        .unwrap_or_default();
    let cwd_part = a
        .cwd
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|c| format!(" ({c})"))
        .unwrap_or_default();
    format!(
        "{}{}  {}  {}{}{}{}{}{}{}{}",
        a.address,
        short_part,
        a.kind,
        a.status,
        parent_part,
        role_part,
        task_part,
        turn_part,
        elapsed_part,
        inst_part,
        cwd_part
    )
}

/// Format cross-session `list_agents` results for human-readable CLI and MCP text output.
pub fn format_list_agents_text(res: &ListAgentsResult) -> String {
    let mut lines = Vec::new();
    if !res.sessions.is_empty() {
        let mut any_live = false;
        for s in &res.sessions {
            lines.push(format!(
                "session: {}/{} [{}]",
                s.host.as_str(),
                s.session_name,
                s.status.as_str()
            ));
            for a in &s.agents {
                any_live = true;
                lines.push(format!("  {}", format_agent_entry_line(a)));
            }
            if s.status == SessionDiscoveryStatus::Unreachable && !s.last_known_agents.is_empty() {
                for a in &s.last_known_agents {
                    lines.push(format!("  [unreachable] {}", format_agent_entry_line(a)));
                }
            }
            for a in &s.exited_agents {
                lines.push(format!("  [exited] {}", format_agent_entry_line(a)));
            }
        }
        if !any_live && res.agents.is_empty() {
            lines.push("No live agents discovered across local workspace sessions.".to_string());
        }
    } else if res.agents.is_empty() {
        lines.push("No live agents discovered across local workspace sessions.".to_string());
    } else {
        for a in &res.agents {
            lines.push(format_agent_entry_line(a));
        }
    }
    for u in &res.unavailable_sessions {
        let sess = u.session_name.as_deref().unwrap_or("*");
        lines.push(format!(
            "unavailable: {}/{} ({}): {}",
            u.host.as_str(),
            sess,
            u.code,
            u.message
        ));
    }
    lines.join("\n")
}

/// Format one-line confirmation for a management `ask_agent` delivery.
pub fn format_manage_ask_line(res: &AskResult) -> String {
    if res.record.delivery == "queued" {
        let reason = res.record.defer_reason.as_deref().unwrap_or("queued");
        return format!(
            "Queued management ask {} → {} (reason={reason}). Retrieve the reply with patmat manage result {} (or MCP get_result).",
            res.record.id, res.to_brief, res.record.id
        );
    }
    format!(
        "Delivered management ask {} → {}. Retrieve the reply with patmat manage result {} (or MCP get_result).",
        res.record.id, res.to_brief, res.record.id
    )
}

/// Format one-line confirmation for a management `send_message` delivery or enqueue.
pub fn format_manage_send_line(res: &AskResult) -> String {
    if res.record.delivery == "queued" {
        let reason = res.record.defer_reason.as_deref().unwrap_or("queued");
        return format!(
            "Queued management task {} → {} (reason={reason}). Inspect result with patmat manage result {} (or MCP get_result).",
            res.record.id, res.to_brief, res.record.id
        );
    }
    format!(
        "Delivered management task {} → {}. Inspect result with patmat manage result {} (or MCP get_result).",
        res.record.id, res.to_brief, res.record.id
    )
}

/// Format `start_agent` result for CLI & MCP text output (#36).
pub fn format_start_agent_text(res: &StartAgentResult) -> String {
    let mut lines = vec![res.message.clone()];
    lines.push(format!(
        "operation_id={}  instance_id={}  address={}  role={}  stage={}",
        res.operation_id,
        res.instance_id,
        res.address,
        res.agent_role,
        res.stage.as_str()
    ));
    if let Some(ref fs) = res.failure_stage {
        lines.push(format!("failure_stage={fs}"));
    }
    if let Some(ref ask_id) = res.initial_ask_id {
        let mut line = format!("first_prompt_id={ask_id}");
        if let Some(ref deliv) = res.initial_delivery {
            line.push_str(&format!("  delivery={deliv}"));
        }
        if let Some(ref qs) = res.initial_queue_state {
            line.push_str(&format!("  queue={qs}"));
        }
        if let Some(ref defer) = res.initial_defer_reason {
            line.push_str(&format!("  defer={defer}"));
        }
        lines.push(line);
    }
    for w in &res.warnings {
        lines.push(format!("Warning: {w}"));
    }
    lines.join("\n")
}

/// Format `rename_agent` result for CLI & MCP text output (#36).
pub fn format_rename_agent_text(res: &RenameAgentResult) -> String {
    let mut lines = vec![res.message.clone()];
    lines.push(format!(
        "operation_id={}  instance_id={}  address={}  short={}  long_term_card_modified={}",
        res.operation_id, res.instance_id, res.address, res.short, res.long_term_card_modified
    ));
    for w in &res.warnings {
        lines.push(format!("Warning: {w}"));
    }
    lines.join("\n")
}

/// Format summary-only cross-entry task history table for CLI & MCP text output (#43 AC5).
pub fn format_list_tasks_text(res: &ListTasksResult) -> String {
    let mut lines = Vec::new();
    if res.tasks.is_empty() {
        lines.push("No matching tasks found.".to_string());
    } else {
        lines.push(format!(
            "Tasks ({} shown, {} matched):",
            res.tasks.len(),
            res.total_matched
        ));
        for t in &res.tasks {
            let turn_part = t.turn.map(|n| format!(" T{n}")).unwrap_or_default();
            let elapsed = format_elapsed_compact(t.elapsed_ms);
            let disc = if t.discrepancy_detected {
                " [discrepancy]"
            } else {
                ""
            };
            lines.push(format!(
                "- {} [{}]{} {} -> {} | status={} | elapsed={}{} | {}",
                t.id,
                t.task_kind,
                turn_part,
                t.origin_address,
                t.target_address,
                t.status,
                elapsed,
                disc,
                t.subject,
            ));
        }
    }
    for u in &res.unavailable_sessions {
        lines.push(format!(
            "Unavailable session {}/{}: {} ({})",
            u.host.as_str(),
            u.session_name.as_deref().unwrap_or("unknown"),
            u.code,
            u.message
        ));
    }
    for w in &res.warnings {
        lines.push(format!("Warning: {w}"));
    }
    lines.join("\n")
}

fn read_manage_stdin_body() -> Result<String, PatmatError> {
    #[cfg(unix)]
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) == 1 };
    #[cfg(windows)]
    let is_tty = patmat::sys_windows::stdin_is_console_tty();
    if is_tty {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "The body goes on stdin: patmat manage ask <target> <<'EOF', then the body on the following lines, ending with EOF",
        ));
    }
    let mut raw_bytes = Vec::new();
    std::io::stdin().read_to_end(&mut raw_bytes).map_err(|e| {
        PatmatError::new(ErrorCode::InvalidBody, format!("failed to read stdin: {e}"))
    })?;
    String::from_utf8(raw_bytes)
        .map_err(|_| PatmatError::new(ErrorCode::InvalidBody, "message body must be valid UTF-8"))
}

fn parse_wait_seconds(flag: &str, raw: &str) -> Result<u64, PatmatError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{flag} expects a non-negative integer in 0..={MAX_WAIT_SECONDS}, got: {raw}"),
        ));
    }
    let secs: u64 = raw.parse().map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{flag} value out of range: {raw}"),
        )
    })?;
    if secs > MAX_WAIT_SECONDS {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{flag} {secs} exceeds maximum allowed value of {MAX_WAIT_SECONDS}"),
        ));
    }
    Ok(secs)
}

fn attach_uncertain_manage_op(err: PatmatError, op_id: &str) -> PatmatError {
    if err.code == ErrorCode::IpcError {
        return PatmatError::new(
            ErrorCode::OperationUnknown,
            format!(
                "IPC connection failed after transmitting management operation {op_id}: {}",
                err.message
            ),
        )
        .with_stage("ipc")
        .with_operation_id(op_id)
        .with_next_step(format!(
            "Run `patmat manage result --operation {op_id}` before deciding whether to resend."
        ));
    }
    err
}

fn attach_uncertain_manage_control_op(
    err: PatmatError,
    op_id: &str,
    operation: &str,
) -> PatmatError {
    if err.code == ErrorCode::IpcError {
        return PatmatError::new(
            ErrorCode::OperationUnknown,
            format!(
                "IPC connection failed during {operation} (operation_id={op_id}); inspect target state with peek_agent / `patmat manage peek` before retrying."
            ),
        )
        .with_stage("ipc")
        .with_operation_id(op_id)
        .with_retry_safe(false)
        .with_next_step("Inspect the target with `peek_agent` or `patmat manage peek <target>` before retrying.")
        .normalized();
    }
    err
}

fn print_manage_err(err: &PatmatError, as_json: bool) {
    let err = err.clone().normalized();
    if as_json {
        let doc = json!({ "ok": false, "error": err });
        println!("{}", serde_json::to_string(&doc).unwrap_or_default());
    }
    eprintln!("{}", err.cli_text());
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn generates_and_validates_64_hex_credentials_and_never_embeds_secrets_in_snippets() {
        let cred = generate_desktop_credential().unwrap();
        assert_eq!(cred.len(), 64);
        assert!(is_valid_credential_hex(&cred));
        assert!(!is_valid_credential_hex("too-short"));
        assert!(!is_valid_credential_hex(&cred.to_ascii_uppercase()));

        let trusted_bin = Path::new("/Users/example/pat-mat/target/release/patmat-rs");
        for (cid, _) in patmat_core::address::DESKTOP_CLIENTS {
            let (snippet, instructions) =
                build_registration_guidance(cid, trusted_bin).expect("valid guidance");
            assert!(snippet.contains("patmat-manage"));
            assert!(snippet.contains(cid));
            assert!(snippet.contains("/Users/example/pat-mat/target/release/patmat-rs"));
            assert!(!snippet.contains(&cred));
            assert!(!snippet.contains("token"));
            assert!(!instructions.is_empty());
        }
        // F5: Relative, traversal, or forbidden shell paths fail validation before rotation.
        assert!(build_registration_guidance("claude-desktop", Path::new("patmat-rs")).is_err());
        assert!(build_registration_guidance("claude-desktop", Path::new("/bin/zsh")).is_err());
        assert!(
            build_registration_guidance(
                "claude-desktop",
                Path::new("/Users/example/../bin/patmat-rs")
            )
            .is_err()
        );
    }

    #[test]
    fn enclosing_app_bundle_distinguishes_nested_app_bundles_from_standalone_helpers() {
        assert_eq!(
            enclosing_app_bundle_for_executable(Path::new(
                "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"
            )),
            Some(PathBuf::from("/Applications/ChatGPT.app"))
        );
        assert_eq!(
            enclosing_app_bundle_for_executable(Path::new(
                "/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)"
            )),
            Some(PathBuf::from(
                "/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app"
            ))
        );
        assert_eq!(
            enclosing_app_bundle_for_executable(Path::new(
                "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
            )),
            Some(PathBuf::from(
                "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app"
            ))
        );
        assert_eq!(
            enclosing_app_bundle_for_executable(Path::new(
                "/Applications/Antigravity.app/Contents/Resources/bin/language_server"
            )),
            None
        );
        assert_eq!(
            enclosing_app_bundle_for_executable(Path::new(
                "/Applications/Claude.app/Contents/Helpers/disclaimer"
            )),
            None
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bare_macho_static_cdhash_consistency_allows_no_bundle_id_and_rejects_replacement() {
        // Positive: bare Mach-O helper (`Info.plist=not bound` -> empty bundle_id) with matching
        // signing_id, team_id, non-empty CDHash, and non-ad-hoc flags.
        assert!(bare_executable_static_matches_running(
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "085a876578654cbd94659996471956894ba23eab",
            0x0001_0000,
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "085a876578654cbd94659996471956894ba23eab",
        ));

        // Negative: on-disk binary replaced (CDHash mismatch even with same signing_id & team_id).
        assert!(!bare_executable_static_matches_running(
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "ffffffffffffffffffffffffffffffffffffffff",
            0x0001_0000,
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "085a876578654cbd94659996471956894ba23eab",
        ));

        // Negative: ad-hoc signature, empty CDHash, mismatched signing_id, or mismatched team_id.
        assert!(!bare_executable_static_matches_running(
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "085a876578654cbd94659996471956894ba23eab",
            SEC_CODE_SIGNATURE_ADHOC,
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "085a876578654cbd94659996471956894ba23eab",
        ));
        assert!(!bare_executable_static_matches_running(
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "",
            0x0001_0000,
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "",
        ));
        assert!(!bare_executable_static_matches_running(
            "",
            "other-helper",
            "Q6L2SF6YDW",
            "085a876578654cbd94659996471956894ba23eab",
            0x0001_0000,
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "085a876578654cbd94659996471956894ba23eab",
        ));
        assert!(!bare_executable_static_matches_running(
            "",
            "disclaimer",
            "2DC432GLL2",
            "085a876578654cbd94659996471956894ba23eab",
            0x0001_0000,
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "085a876578654cbd94659996471956894ba23eab",
        ));
        // Negative: one empty and one non-empty bundle_id MUST be rejected.
        assert!(!bare_executable_static_matches_running(
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "085a876578654cbd94659996471956894ba23eab",
            0x0001_0000,
            "com.anthropic.claudefordesktop",
            "disclaimer",
            "Q6L2SF6YDW",
            "085a876578654cbd94659996471956894ba23eab",
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_inspect_verifies_live_claude_app_and_bare_disclaimer_when_installed() {
        let app = Path::new("/Applications/Claude.app");
        let disclaimer = app.join("Contents/Helpers/disclaimer");
        if !app.is_dir() || !disclaimer.is_file() {
            return;
        }
        let profile = profile_for_client("claude-desktop").expect("claude-desktop profile");
        let expected = profile.expected_identity();
        let canonical = fs::canonicalize(app).expect("canonical Claude.app");
        let inspected =
            inspect_native_app_bundle(&canonical, &canonical.to_string_lossy(), &expected)
                .expect("Claude.app must pass native Developer ID bundle inspection");
        assert_eq!(
            inspected.bundle_id.as_deref(),
            Some("com.anthropic.claudefordesktop")
        );
        assert_eq!(
            inspected.signing_id.as_deref(),
            Some("com.anthropic.claudefordesktop")
        );
        assert_eq!(inspected.team_id.as_deref(), Some("Q6L2SF6YDW"));

        // Verify bare Mach-O `Contents/Helpers/disclaimer` via `patmat_sec_verify_static_executable`.
        let canon_disclaimer = fs::canonicalize(&disclaimer).expect("canonical disclaimer");
        assert_eq!(enclosing_app_bundle_for_executable(&canon_disclaimer), None);
        let c_exe = CString::new(canon_disclaimer.to_string_lossy().as_bytes()).unwrap();
        let mut bid = [0 as libc::c_char; 512];
        let mut sid = [0 as libc::c_char; 512];
        let mut team = [0 as libc::c_char; 128];
        let mut cdhash = [0 as libc::c_char; 128];
        let mut flags: u32 = 0;
        let mut err = [0 as libc::c_char; 256];
        let rc = unsafe {
            patmat_sec_verify_static_executable(
                c_exe.as_ptr(),
                bid.as_mut_ptr(),
                bid.len(),
                sid.as_mut_ptr(),
                sid.len(),
                team.as_mut_ptr(),
                team.len(),
                cdhash.as_mut_ptr(),
                cdhash.len(),
                &raw mut flags,
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert_eq!(
            rc,
            0,
            "Contents/Helpers/disclaimer static executable verification failed: {}",
            unsafe { CStr::from_ptr(err.as_ptr()) }.to_string_lossy()
        );
        let bid_s = unsafe { CStr::from_ptr(bid.as_ptr()) }.to_string_lossy();
        let sid_s = unsafe { CStr::from_ptr(sid.as_ptr()) }.to_string_lossy();
        let team_s = unsafe { CStr::from_ptr(team.as_ptr()) }.to_string_lossy();
        let cdhash_s = unsafe { CStr::from_ptr(cdhash.as_ptr()) }.to_string_lossy();
        assert_eq!(
            bid_s, "",
            "bare Mach-O disclaimer must NOT alias signing_id as bundle_id"
        );
        assert_eq!(sid_s, "disclaimer");
        assert_eq!(team_s, "Q6L2SF6YDW");
        assert!(!cdhash_s.is_empty());
        assert_eq!(flags & SEC_CODE_SIGNATURE_ADHOC, 0);

        // Positive & negative on-disk vs running CDHash consistency check.
        assert!(verify_bare_executable_matches_running(
            &canon_disclaimer,
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            &cdhash_s,
        ));
        assert!(!verify_bare_executable_matches_running(
            &canon_disclaimer,
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "0000000000000000000000000000000000000000",
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn kern_procargs2_reads_strict_argc_without_env_leakage() {
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "sleep 10",
                "codex",
                "-c",
                "features.code_mode_host=true",
                "",
                "app-server",
            ])
            .env("PATMAT_PROCARGS_SECRET_ENV", "TOP_SECRET_ENV_DO_NOT_LEAK")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn /bin/sh sleep");
        let pid = child.id() as i32;

        // Wait briefly for execve to complete so KERN_PROCARGS2 reflects /bin/sh rather than fork.
        let mut observed = None;
        for _ in 0..40 {
            if let Some(argv) = read_native_process_argv(pid) {
                if argv.first().map(String::as_str) == Some("/bin/sh") {
                    observed = Some(argv);
                    break;
                }
            }
            thread::sleep(Duration::from_millis(15));
        }

        let _ = child.kill();
        let _ = child.wait();

        let argv = observed.expect("read_native_process_argv must read spawned /bin/sh argv");
        assert_eq!(
            argv,
            vec![
                "/bin/sh",
                "-c",
                "sleep 10",
                "codex",
                "-c",
                "features.code_mode_host=true",
                "",
                "app-server",
            ]
        );
        assert!(
            argv.iter()
                .all(|a| !a.contains("PATMAT_PROCARGS_SECRET_ENV")
                    && !a.contains("TOP_SECRET_ENV_DO_NOT_LEAK")),
            "environment block must never bleed into parsed argv"
        );
    }

    #[cfg(target_os = "macos")]
    fn posix_spawn_child(
        exe: &Path,
        argv: &[&str],
        envp: &[&str],
        start_suspended: bool,
    ) -> libc::pid_t {
        use std::ptr;

        const POSIX_SPAWN_START_SUSPENDED: libc::c_short = 0x0080;

        let c_exe = CString::new(exe.to_string_lossy().as_bytes()).expect("exe CString");
        let c_argv: Vec<CString> = argv
            .iter()
            .map(|s| CString::new(*s).expect("argv CString"))
            .collect();
        let mut argv_ptrs: Vec<*mut libc::c_char> = c_argv
            .iter()
            .map(|s| s.as_ptr() as *mut libc::c_char)
            .collect();
        argv_ptrs.push(ptr::null_mut());

        let c_envp: Vec<CString> = envp
            .iter()
            .map(|s| CString::new(*s).expect("envp CString"))
            .collect();
        let mut envp_ptrs: Vec<*mut libc::c_char> = c_envp
            .iter()
            .map(|s| s.as_ptr() as *mut libc::c_char)
            .collect();
        envp_ptrs.push(ptr::null_mut());

        let mut attr: libc::posix_spawnattr_t = ptr::null_mut();
        assert_eq!(unsafe { libc::posix_spawnattr_init(&mut attr) }, 0);
        if start_suspended {
            assert_eq!(
                unsafe { libc::posix_spawnattr_setflags(&mut attr, POSIX_SPAWN_START_SUSPENDED) },
                0
            );
        }

        let mut pid: libc::pid_t = 0;
        let rc = unsafe {
            libc::posix_spawn(
                &mut pid,
                c_exe.as_ptr(),
                ptr::null(),
                &attr,
                argv_ptrs.as_ptr(),
                envp_ptrs.as_ptr(),
            )
        };
        unsafe {
            libc::posix_spawnattr_destroy(&mut attr);
        }
        assert_eq!(
            rc,
            0,
            "posix_spawn failed for {} with errno={rc}",
            exe.display()
        );
        assert!(pid > 0);
        pid
    }

    #[cfg(target_os = "macos")]
    struct SpawnedChildGuard(libc::pid_t);

    #[cfg(target_os = "macos")]
    impl Drop for SpawnedChildGuard {
        fn drop(&mut self) {
            unsafe {
                libc::kill(self.0, libc::SIGKILL);
                let mut status: libc::c_int = 0;
                let _ = libc::waitpid(self.0, &mut status, 0);
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn kern_procargs2_rejects_empty_argv0_without_envp_leakage() {
        let sleep_bin = Path::new("/bin/sleep");

        // Case 1 (MF-D1 Codex exec-server smuggling): argv=["", "exec-server"], envp[0]="app-server".
        // Spawned suspended so KERN_PROCARGS2 holds the exact exec image without premature exit.
        let child1 = SpawnedChildGuard(posix_spawn_child(
            sleep_bin,
            &["", "exec-server"],
            &["app-server", "SECRET_TOKEN=TOPSECRET123"],
            true,
        ));
        assert_eq!(
            read_native_process_argv(child1.0),
            None,
            "empty argv[0] with spoofed envp[0]=app-server MUST fail closed (None)"
        );

        // Case 2 (MF-D1 Aperitif subtype smuggling): argv=["", "", "--type=gpu-process"].
        let child2 = SpawnedChildGuard(posix_spawn_child(
            sleep_bin,
            &["", "", "--type=gpu-process"],
            &[
                "--type=utility",
                "--utility-sub-type=node.mojom.NodeService",
                "SECRET_TOKEN=TOPSECRET123",
            ],
            true,
        ));
        assert_eq!(
            read_native_process_argv(child2.0),
            None,
            "multiple leading empty argv entries MUST fail closed (None)"
        );

        // Case 3 (live running process): argv=["", "5"], envp=["app-server", "SECRET_TOKEN=..."].
        let child3 = SpawnedChildGuard(posix_spawn_child(
            sleep_bin,
            &["", "5"],
            &["app-server", "SECRET_TOKEN=TOPSECRET123"],
            false,
        ));
        // Poll briefly so execve completes; every observation MUST return None.
        for _ in 0..10 {
            assert_eq!(
                read_native_process_argv(child3.0),
                None,
                "live process with empty argv[0] MUST fail closed with zero envp leakage"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn kern_procargs2_exact_alignment_across_all_8_exec_len_residues() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let canon_dir = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
        let mut seen_residues = [false; 8];

        for pad in 0..8usize {
            let name = format!("s{}", "a".repeat(pad));
            let link_path = canon_dir.join(&name);
            symlink("/bin/sleep", &link_path).expect("symlink /bin/sleep");

            let path_str = link_path.to_string_lossy().into_owned();
            let residue = path_str.len() % 8;
            seen_residues[residue] = true;

            let child = SpawnedChildGuard(posix_spawn_child(
                &link_path,
                &[&path_str, "5"],
                &["SENTINEL_ENV=DO_NOT_LEAK"],
                false,
            ));

            let mut observed = None;
            for _ in 0..40 {
                if let Some(argv) = read_native_process_argv(child.0) {
                    if argv.first().map(String::as_str) == Some(path_str.as_str()) {
                        observed = Some(argv);
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(15));
            }
            drop(child);

            let argv = observed.unwrap_or_else(|| {
                panic!(
                    "read_native_process_argv must succeed for exec_len={} (residue={residue}): {}",
                    path_str.len(),
                    path_str
                )
            });
            assert_eq!(
                argv,
                vec![path_str.clone(), "5".to_string()],
                "exact argv mismatch at residue={residue} (exec_len={})",
                path_str.len()
            );
            assert!(
                argv.iter()
                    .all(|a| !a.contains("SENTINEL_ENV") && !a.contains("DO_NOT_LEAK")),
                "envp leaked at residue={residue}"
            );
        }

        assert!(
            seen_residues.iter().all(|&seen| seen),
            "expected all 8 exec_len % 8 residues to be tested: {seen_residues:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_argv_classification_binds_wrapped_peer_and_rejects_unsigned_bare_exe() {
        use std::process::{Command, Stdio};

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let fake_peer = tmp.path().join("patmat-rs");
        fs::write(&fake_peer, b"not-a-signed-macho").expect("write fake peer");
        let canon_peer = fs::canonicalize(&fake_peer).expect("canonical fake peer");
        let other_peer = tmp.path().join("other-bin");
        fs::write(&other_peer, b"other").expect("write other bin");
        let canon_other = fs::canonicalize(&other_peer).expect("canonical other bin");

        // Unsigned file MUST fail `verify_bare_executable_matches_running`.
        assert!(!verify_bare_executable_matches_running(
            &canon_peer,
            "",
            "disclaimer",
            "Q6L2SF6YDW",
            "085a876578654cbd94659996471956894ba23eab",
        ));

        // Spawn a real process whose KERN_PROCARGS2 carries the exact 8-arg disclaimer argv
        // (verified via `read_native_process_argv`), and check `classify_process_argv_with_context`
        // for matching peer, mismatched peer, untrusted peer, and substituted `argv[3]`.
        let disclaimer_path = Path::new("/Applications/Claude.app/Contents/Helpers/disclaimer");
        let peer_str = canon_peer.to_string_lossy().into_owned();
        let other_str = canon_other.to_string_lossy().into_owned();
        let mut sh = Command::new("/bin/sh")
            .args([
                "-c",
                "sleep 10",
                "/Applications/Claude.app/Contents/Helpers/disclaimer",
                "--pgroup",
                "--",
                &peer_str,
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ])
            .env("PATMAT_SECRET_ENV", "MUST_NOT_LEAK_ARGV")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sh");
        let pid = sh.id() as i32;
        let mut observed = None;
        for _ in 0..40 {
            if let Some(argv) = read_native_process_argv(pid) {
                if argv.len() == 11 && argv[0] == "/bin/sh" {
                    observed = Some(argv);
                    break;
                }
            }
            thread::sleep(Duration::from_millis(15));
        }
        let _ = sh.kill();
        let _ = sh.wait();

        let observed = observed.expect("read native argv from /bin/sh");
        assert!(
            observed
                .iter()
                .all(|a| !a.contains("PATMAT_SECRET_ENV") && !a.contains("MUST_NOT_LEAK_ARGV"))
        );
        let disclaimer_slice: Vec<&str> = observed[3..].iter().map(String::as_str).collect();
        assert_eq!(disclaimer_slice.len(), 8);

        let matching_ctx = PeerArgvContext {
            canonical_peer_executable: &canon_peer,
            trusted_patmat_executable: &canon_peer,
        };
        assert_eq!(
            classify_process_argv_with_context(
                disclaimer_path,
                &disclaimer_slice,
                Some(&matching_ctx),
            ),
            Some(ProcessArgvRole::ClaudeDisclaimerMcp)
        );

        // Mismatched wrapped peer executable MUST return None.
        let wrong_peer_ctx = PeerArgvContext {
            canonical_peer_executable: &canon_other,
            trusted_patmat_executable: &canon_other,
        };
        assert_eq!(
            classify_process_argv_with_context(
                disclaimer_path,
                &disclaimer_slice,
                Some(&wrong_peer_ctx),
            ),
            None
        );

        // Untrusted peer (matches argv[3] but differs from trusted daemon binary) MUST return None.
        let untrusted_ctx = PeerArgvContext {
            canonical_peer_executable: &canon_peer,
            trusted_patmat_executable: &canon_other,
        };
        assert_eq!(
            classify_process_argv_with_context(
                disclaimer_path,
                &disclaimer_slice,
                Some(&untrusted_ctx),
            ),
            None
        );

        // Wrong argv[3] pointing to another real file on disk MUST return None.
        let mut wrong_wrapped = disclaimer_slice.clone();
        wrong_wrapped[3] = &other_str;
        assert_eq!(
            classify_process_argv_with_context(
                disclaimer_path,
                &wrong_wrapped,
                Some(&matching_ctx),
            ),
            None
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_inspect_verifies_live_codex_desktop_bundles_when_installed() {
        let app = Path::new("/Applications/ChatGPT.app");
        let codex_cli = app.join("Contents/Resources/codex-cli/CodexCLI.app");
        if !app.is_dir() || !codex_cli.is_dir() {
            return;
        }
        let profile = profile_for_client("codex-desktop").expect("codex-desktop profile");
        let expected = profile.expected_identity();
        let canonical = fs::canonicalize(app).expect("canonical ChatGPT.app");
        let inspected =
            inspect_native_app_bundle(&canonical, &canonical.to_string_lossy(), &expected)
                .expect("ChatGPT.app must pass native Developer ID bundle inspection");
        assert_eq!(inspected.bundle_id.as_deref(), Some("com.openai.codex"));
        assert_eq!(inspected.signing_id.as_deref(), Some("com.openai.codex"));
        assert_eq!(inspected.team_id.as_deref(), Some("2DC432GLL2"));

        // Verify CodexCLI.app static bundle metadata directly via Security.framework.
        let c_cli = CString::new(codex_cli.to_string_lossy().as_bytes()).unwrap();
        let mut bid = [0 as libc::c_char; 512];
        let mut sid = [0 as libc::c_char; 512];
        let mut team = [0 as libc::c_char; 128];
        let mut cdhash = [0 as libc::c_char; 128];
        let mut flags: u32 = 0;
        let mut err = [0 as libc::c_char; 256];
        let rc = unsafe {
            patmat_sec_verify_static_bundle(
                c_cli.as_ptr(),
                bid.as_mut_ptr(),
                bid.len(),
                sid.as_mut_ptr(),
                sid.len(),
                team.as_mut_ptr(),
                team.len(),
                cdhash.as_mut_ptr(),
                cdhash.len(),
                &raw mut flags,
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert_eq!(rc, 0, "CodexCLI.app static bundle verification failed");
        let bid_s = unsafe { CStr::from_ptr(bid.as_ptr()) }.to_string_lossy();
        let sid_s = unsafe { CStr::from_ptr(sid.as_ptr()) }.to_string_lossy();
        let team_s = unsafe { CStr::from_ptr(team.as_ptr()) }.to_string_lossy();
        let cdhash_s = unsafe { CStr::from_ptr(cdhash.as_ptr()) }.to_string_lossy();
        assert_eq!(bid_s, "com.openai.codex.cli");
        assert_eq!(sid_s, "codex");
        assert_eq!(team_s, "2DC432GLL2");
        assert!(!cdhash_s.is_empty());
        assert_eq!(flags & SEC_CODE_SIGNATURE_ADHOC, 0);

        // Also verify Codex (Aperitif).app under its single numeric version directory.
        let versions_dir = app.join("Contents/Frameworks/Codex Framework.framework/Versions");
        if let Ok(entries) = fs::read_dir(&versions_dir) {
            let mut verified_aperitif = false;
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(ver) = name.to_str() else { continue };
                if !patmat::desktop::is_single_numeric_version_component(ver) {
                    continue;
                }
                let aperitif = entry.path().join("Helpers/Codex (Aperitif).app");
                if !aperitif.is_dir() {
                    continue;
                }
                let c_ap = CString::new(aperitif.to_string_lossy().as_bytes()).unwrap();
                let rc_ap = unsafe {
                    patmat_sec_verify_static_bundle(
                        c_ap.as_ptr(),
                        bid.as_mut_ptr(),
                        bid.len(),
                        sid.as_mut_ptr(),
                        sid.len(),
                        team.as_mut_ptr(),
                        team.len(),
                        cdhash.as_mut_ptr(),
                        cdhash.len(),
                        &raw mut flags,
                        err.as_mut_ptr(),
                        err.len(),
                    )
                };
                assert_eq!(rc_ap, 0, "Aperitif static bundle verification failed");
                assert_eq!(
                    unsafe { CStr::from_ptr(bid.as_ptr()) }.to_string_lossy(),
                    "com.openai.codex.helper"
                );
                assert_eq!(
                    unsafe { CStr::from_ptr(sid.as_ptr()) }.to_string_lossy(),
                    "com.openai.codex.helper"
                );
                assert_eq!(
                    unsafe { CStr::from_ptr(team.as_ptr()) }.to_string_lossy(),
                    "2DC432GLL2"
                );
                assert_eq!(flags & SEC_CODE_SIGNATURE_ADHOC, 0);
                verified_aperitif = true;
            }
            assert!(
                verified_aperitif,
                "expected at least one numeric version dir containing Codex (Aperitif).app"
            );
        }

        // Optional read-only check against live running PIDs when explicitly requested via env.
        let record = patmat::desktop::verify_inspected_bundle(profile, &inspected)
            .expect("verify_inspected_bundle");
        if let Ok(pid_str) = std::env::var("PATMAT_VERIFY_LIVE_ALLOW_PID") {
            let live_pid: i32 = pid_str.parse().expect("valid allow pid");
            let trusted = resolve_trusted_patmat_identity().expect("trusted identity");
            let chain = collect_native_verified_chain_with_trusted_identity(
                live_pid,
                "codex-desktop",
                &record,
                &trusted,
            )
            .expect("collect live allow chain");
            let role = evaluate_origin_with_invariants(profile, &record, &chain, &trusted)
                .expect("live CodexCLI app-server -> Aperitif -> ChatGPT.app chain MUST PASS");
            assert_eq!(
                role,
                patmat::desktop::codex::CODEX_DESKTOP_VERIFIED_CHAIN_ROLE
            );
        }
        if let Ok(pid_str) = std::env::var("PATMAT_VERIFY_LIVE_DENY_PID") {
            let deny_pid: i32 = pid_str.parse().expect("valid deny pid");
            let trusted = resolve_trusted_patmat_identity().expect("trusted identity");
            let chain_res = collect_native_verified_chain_with_trusted_identity(
                deny_pid,
                "codex-desktop",
                &record,
                &trusted,
            );
            assert!(
                chain_res.is_err()
                    || evaluate_origin_with_invariants(
                        profile,
                        &record,
                        chain_res.as_ref().unwrap(),
                        &trusted,
                    )
                    .is_err(),
                "live non-app-server / exec-server PID MUST be denied"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn f4_native_live_code_identity_verifies_self_and_rejects_wrong_or_swapped_binary() {
        let trusted = resolve_trusted_patmat_identity()
            .expect("macOS test binary must resolve canonical executable and live CDHash");
        assert!(trusted.canonical_executable.is_absolute());
        let self_cdhash = trusted
            .code_cdhash
            .as_deref()
            .expect("macOS trusted identity must carry non-empty live CDHash");
        assert!(is_valid_cdhash_hex(self_cdhash));
        assert_eq!(
            patmat::desktop::inspect_static_executable_cdhash(&trusted.canonical_executable)
                .as_deref(),
            Some(self_cdhash),
            "static CDHash of daemon binary must match live SecCode CDHash"
        );

        // 1. Mid-check stability rejects changed path, changed (dev, ino), or changed CDHash.
        let snap = capture_self_executable_snapshot().unwrap();
        assert!(
            ensure_trusted_identity_stable(&snap, &snap, Some(self_cdhash), Some(self_cdhash))
                .is_ok()
        );
        let mut diff_ino = snap.clone();
        diff_ino.ino = diff_ino.ino.wrapping_add(1);
        assert!(
            ensure_trusted_identity_stable(&snap, &diff_ino, Some(self_cdhash), Some(self_cdhash))
                .is_err()
        );
        assert!(
            ensure_trusted_identity_stable(
                &snap,
                &snap,
                Some(self_cdhash),
                Some("0000000000000000000000000000000000000000"),
            )
            .is_err()
        );

        // 2. Spawn a real `/bin/sleep` process and verify:
        //    - Its live CDHash fails against our trusted `self_cdhash`.
        //    - Passing `/bin/true` (different binary) as on-disk path for `/bin/sleep`'s PID fails
        //      (detects on-disk binary swap even if paths were forged).
        //    - Same-name binary copy at a different path fails `canonical_executable` + CDHash check.
        let sleep_bin = fs::canonicalize(Path::new("/bin/sleep")).expect("canonical /bin/sleep");
        let sleep_str = sleep_bin.to_string_lossy().into_owned();
        let child = SpawnedChildGuard(posix_spawn_child(
            &sleep_bin,
            &[&sleep_str, "10"],
            &[],
            false,
        ));
        let mut sleep_cdhash = None;
        let mut last_err = String::new();
        for _ in 0..40 {
            match verify_live_code_identity(child.0, &sleep_bin, None) {
                Ok(h) => {
                    sleep_cdhash = Some(h);
                    break;
                }
                Err(err) => {
                    last_err = err.to_string();
                }
            }
            thread::sleep(Duration::from_millis(15));
        }
        let sleep_cdhash = sleep_cdhash
            .unwrap_or_else(|| panic!("live /bin/sleep must yield valid CDHash: {last_err}"));
        assert_ne!(sleep_cdhash, self_cdhash);

        // Wrong expected CDHash (daemon's CDHash vs peer `/bin/sleep`) MUST fail closed!
        assert!(verify_live_code_identity(child.0, &sleep_bin, Some(self_cdhash)).is_err());

        // Swapped on-disk binary at canonical path (`/usr/bin/true` vs running `/bin/sleep`) MUST fail!
        let true_bin =
            fs::canonicalize(Path::new("/usr/bin/true")).expect("canonical /usr/bin/true");
        assert!(verify_live_code_identity(child.0, &true_bin, None).is_err());

        // Unsigned file on disk MUST fail static CDHash inspection!
        let tmp = tempfile::TempDir::new().unwrap();
        let fake = tmp.path().join("patmat-rs");
        fs::write(&fake, b"#!/bin/sh\necho fake\n").unwrap();
        assert_eq!(
            patmat::desktop::inspect_static_executable_cdhash(&fake),
            None
        );

        // 3. Same-name copy at a different path, followed by atomic on-disk binary swap while
        //    running: before swap, `verify_live_code_identity` succeeds for its own CDHash (and
        //    fails against `self_cdhash`); after replacing the file on disk with a different signed
        //    binary at the SAME path, `verify_live_code_identity` MUST fail closed!
        let copied_sleep = tmp.path().join("swappable-patmat-rs");
        fs::copy(&sleep_bin, &copied_sleep).expect("copy /bin/sleep");
        let copied_sleep_canon = fs::canonicalize(&copied_sleep).expect("canonical copied sleep");
        let copied_sleep_str = copied_sleep_canon.to_string_lossy().into_owned();
        let swap_child = SpawnedChildGuard(posix_spawn_child(
            &copied_sleep_canon,
            &[&copied_sleep_str, "10"],
            &[],
            false,
        ));
        let mut copied_cdhash = None;
        for _ in 0..40 {
            if let Ok(h) = verify_live_code_identity(swap_child.0, &copied_sleep_canon, None) {
                copied_cdhash = Some(h);
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let copied_cdhash =
            copied_cdhash.expect("live copied /bin/sleep must verify before on-disk swap");
        assert_eq!(copied_cdhash, sleep_cdhash);
        // Same-name/different-path binary still fails against daemon's `self_cdhash`.
        assert!(
            verify_live_code_identity(swap_child.0, &copied_sleep_canon, Some(self_cdhash))
                .is_err()
        );
        // Atomically replace the on-disk file with `/usr/bin/true` while `swap_child` is running.
        let replacement_tmp = tmp.path().join("replacement.tmp");
        fs::copy(&true_bin, &replacement_tmp).expect("copy /usr/bin/true");
        fs::rename(&replacement_tmp, &copied_sleep_canon).expect("atomic swap on-disk binary");
        assert!(
            verify_live_code_identity(swap_child.0, &copied_sleep_canon, None).is_err(),
            "swapping executable on disk at the same canonical path must fail live code identity"
        );
    }

    fn test_runtime_paths(root: &Path) -> RuntimePaths {
        let state_dir = root.join("state");
        let runtime_dir = root.join("run");
        let uid = crate::paths::effective_uid();
        RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: root.join("config"),
            socket_path: runtime_dir.join("patmatd.sock"),
            state_dir,
            runtime_dir,
            test_mode: true,
            uid,
        }
    }

    #[test]
    fn s1_prepared_credential_removal_rejects_unsafe_dir_and_propagates_metadata_errors() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let paths = test_runtime_paths(tmp.path());
        fs::create_dir_all(&paths.state_dir).unwrap();
        fs::set_permissions(&paths.state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let victim_dir = tmp.path().join("victim");
        fs::create_dir_all(&victim_dir).unwrap();
        fs::set_permissions(&victim_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let victim_token = victim_dir.join("claude-desktop.token");
        fs::write(&victim_token, "VICTIM_DO_NOT_DELETE").unwrap();

        // 1. Symlinked credentials_dir -> prepare refuses before touching anything.
        symlink(&victim_dir, &paths.credentials_dir).unwrap();
        let sym_err = PreparedCredentialRemoval::prepare(&paths, "claude-desktop")
            .err()
            .expect("symlinked credentials_dir must fail prepare");
        assert_eq!(sym_err.code, ErrorCode::DaemonUnavailable);
        assert_eq!(
            fs::read_to_string(&victim_token).unwrap(),
            "VICTIM_DO_NOT_DELETE"
        );
        fs::remove_file(&paths.credentials_dir).unwrap();

        // 2. Non-directory credentials_dir -> prepare refuses.
        fs::write(&paths.credentials_dir, "not a dir").unwrap();
        let file_err = PreparedCredentialRemoval::prepare(&paths, "claude-desktop")
            .err()
            .expect("non-directory credentials_dir must fail prepare");
        assert_eq!(file_err.code, ErrorCode::DaemonUnavailable);
        fs::remove_file(&paths.credentials_dir).unwrap();

        // 3. Unsafe permissions (0755) credentials_dir -> prepare refuses.
        fs::create_dir(&paths.credentials_dir).unwrap();
        fs::set_permissions(&paths.credentials_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let perm_err = PreparedCredentialRemoval::prepare(&paths, "claude-desktop")
            .err()
            .expect("0755 credentials_dir must fail prepare");
        assert_eq!(perm_err.code, ErrorCode::AuthDenied);

        // 4. Non-NotFound metadata error (mode 0000 dir -> EACCES on target stat) -> prepare MUST
        //    propagate StoreFailure instead of silently ignoring non-NotFound errors.
        fs::set_permissions(&paths.credentials_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let eacces_err = PreparedCredentialRemoval::prepare(&paths, "claude-desktop")
            .err()
            .expect("EACCES inspecting target must propagate from prepare");
        assert_eq!(eacces_err.code, ErrorCode::StoreFailure);
        fs::set_permissions(&paths.credentials_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // 5. credentials_dir swapped to symlink between prepare and stage_remove -> stage_remove
        //    refuses and leaves victim untouched.
        let tok_path = credential_file_path(&paths, "claude-desktop");
        fs::write(&tok_path, "aaaa\n").unwrap();
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut rem_dir_swap =
            PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        let moved_real_dir = tmp.path().join("real-creds-moved");
        fs::rename(&paths.credentials_dir, &moved_real_dir).unwrap();
        symlink(&victim_dir, &paths.credentials_dir).unwrap();
        let swap_err = rem_dir_swap
            .stage_remove()
            .expect_err("stage_remove must reject symlinked credentials_dir");
        assert_eq!(swap_err.code, ErrorCode::AuthDenied);
        assert_eq!(
            fs::read_to_string(&victim_token).unwrap(),
            "VICTIM_DO_NOT_DELETE"
        );
        fs::remove_file(&paths.credentials_dir).unwrap();
        fs::rename(&moved_real_dir, &paths.credentials_dir).unwrap();

        // 6. target replaced by symlink between prepare and stage_remove -> stage_remove refuses.
        let mut rem_target_swap =
            PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        fs::remove_file(&tok_path).unwrap();
        symlink(&victim_token, &tok_path).unwrap();
        let target_swap_err = rem_target_swap
            .stage_remove()
            .expect_err("stage_remove must reject symlinked target");
        assert_eq!(target_swap_err.code, ErrorCode::AuthDenied);
        assert_eq!(
            fs::read_to_string(&victim_token).unwrap(),
            "VICTIM_DO_NOT_DELETE"
        );
        fs::remove_file(&tok_path).unwrap();

        // 7. target missing and backup_path replaced by symlink between prepare and stage_remove ->
        //    stage_remove refuses and never unlinks symlink.
        let backup_path = credential_backup_path(&paths, "claude-desktop");
        let mut rem_backup_swap =
            PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        symlink(&victim_token, &backup_path).unwrap();
        let backup_swap_err = rem_backup_swap
            .stage_remove()
            .expect_err("stage_remove must reject symlinked backup when target is missing");
        assert_eq!(backup_swap_err.code, ErrorCode::AuthDenied);
        assert!(fs::symlink_metadata(&backup_path).is_ok());
        assert_eq!(
            fs::read_to_string(&victim_token).unwrap(),
            "VICTIM_DO_NOT_DELETE"
        );
        fs::remove_file(&backup_path).unwrap();
    }

    #[test]
    fn s1_prepared_credential_removal_validates_restore_and_finish_committed() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let paths = test_runtime_paths(tmp.path());
        paths.ensure_private_dirs().unwrap();

        let tok_path = credential_file_path(&paths, "claude-desktop");
        let backup_path = credential_backup_path(&paths, "claude-desktop");
        let tok_hex = "1111111111111111111111111111111111111111111111111111111111111111";

        // 1. Happy path: stage_remove -> try_restore restores original token cleanly.
        fs::write(&tok_path, format!("{tok_hex}\n")).unwrap();
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut rem = PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        assert!(rem.stage_remove().unwrap());
        assert!(!tok_path.exists());
        assert!(backup_path.exists());
        rem.try_restore().unwrap();
        assert_eq!(fs::read_to_string(&tok_path).unwrap().trim(), tok_hex);
        assert!(!backup_path.exists());

        // 2. Restore rejects changed backup inode and records last_error via restore().
        //    Create the replacement file BEFORE unlinking/renaming over `backup_path` so
        //    filesystems with immediate inode reuse (e.g. Linux ext4/tmpfs) cannot recycle the
        //    original backup inode onto the replacement file.
        let mut rem_inode = PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        assert!(rem_inode.stage_remove().unwrap());
        let replacement_backup = tmp.path().join("replacement-backup.tok");
        fs::write(&replacement_backup, "different-inode\n").unwrap();
        fs::rename(&replacement_backup, &backup_path).unwrap();
        let inode_err = rem_inode
            .try_restore()
            .expect_err("try_restore must reject replaced backup inode");
        assert_eq!(inode_err.code, ErrorCode::AuthDenied);
        rem_inode.restore();
        assert_eq!(
            rem_inode.last_error().map(|e| e.code),
            Some(ErrorCode::AuthDenied)
        );
        assert!(!tok_path.exists());
        fs::remove_file(&backup_path).unwrap();

        // 3. Finish rejects symlinked backup without unlinking it.
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, "KEEP_ME").unwrap();
        fs::write(&tok_path, format!("{tok_hex}\n")).unwrap();
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut rem_fin_sym = PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        assert!(rem_fin_sym.stage_remove().unwrap());
        fs::remove_file(&backup_path).unwrap();
        symlink(&outside, &backup_path).unwrap();
        let fin_sym_err = rem_fin_sym
            .try_finish_committed()
            .expect_err("try_finish_committed must reject symlinked backup");
        assert_eq!(fin_sym_err.code, ErrorCode::AuthDenied);
        assert!(fs::symlink_metadata(&backup_path).is_ok());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "KEEP_ME");
        fs::remove_file(&backup_path).unwrap();

        // 4. Finish propagates non-NotFound remove_file I/O errors (read-only 0500 dir -> EACCES).
        fs::write(&tok_path, format!("{tok_hex}\n")).unwrap();
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut rem_fin_io = PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        assert!(rem_fin_io.stage_remove().unwrap());
        fs::set_permissions(&paths.credentials_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let fin_io_err = rem_fin_io
            .try_finish_committed()
            .expect_err("try_finish_committed must propagate EACCES from remove_file");
        assert_eq!(fin_io_err.code, ErrorCode::StoreFailure);
        rem_fin_io.finish_committed();
        assert_eq!(
            rem_fin_io.last_error().map(|e| e.code),
            Some(ErrorCode::StoreFailure)
        );
        fs::set_permissions(&paths.credentials_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_file(&backup_path).unwrap();
    }

    #[test]
    fn s1_prepared_credential_removal_deleted_dir_fails_closed_without_recreating() {
        let tmp = tempfile::TempDir::new().unwrap();
        let paths = test_runtime_paths(tmp.path());
        paths.ensure_private_dirs().unwrap();

        let tok_path = credential_file_path(&paths, "claude-desktop");
        let tok_hex = "3333333333333333333333333333333333333333333333333333333333333333";

        // 1. Delete credentials_dir between prepare and stage_remove -> fails closed and NEVER
        //    recreates credentials_dir.
        fs::write(&tok_path, format!("{tok_hex}\n")).unwrap();
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut rem_stage = PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        fs::remove_dir_all(&paths.credentials_dir).unwrap();
        let stage_err = rem_stage
            .stage_remove()
            .expect_err("stage_remove must fail closed when credentials_dir was deleted");
        assert_eq!(stage_err.code, ErrorCode::StoreFailure);
        assert_eq!(
            fs::symlink_metadata(&paths.credentials_dir)
                .expect_err("credentials_dir must NOT be recreated by stage_remove")
                .kind(),
            std::io::ErrorKind::NotFound
        );

        // 2. Replacing credentials_dir with a fresh 0700 directory, a regular file, or loosening
        //    permissions between prepare and stage_remove all fail closed with AuthDenied.
        paths.ensure_private_dirs().unwrap();
        fs::write(&tok_path, format!("{tok_hex}\n")).unwrap();
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut rem_replaced =
            PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        let moved_dir = tmp.path().join("moved-creds");
        fs::rename(&paths.credentials_dir, &moved_dir).unwrap();
        fs::create_dir(&paths.credentials_dir).unwrap();
        fs::set_permissions(&paths.credentials_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let decoy_tok = credential_file_path(&paths, "claude-desktop");
        fs::write(&decoy_tok, "DECOY_KEEP\n").unwrap();
        fs::set_permissions(&decoy_tok, fs::Permissions::from_mode(0o600)).unwrap();
        let replaced_err = rem_replaced
            .stage_remove()
            .expect_err("stage_remove must reject replaced credentials_dir inode");
        assert_eq!(replaced_err.code, ErrorCode::AuthDenied);
        assert_eq!(fs::read_to_string(&decoy_tok).unwrap(), "DECOY_KEEP\n");

        fs::remove_dir_all(&paths.credentials_dir).unwrap();
        fs::write(&paths.credentials_dir, "regular-file").unwrap();
        let non_dir_err = rem_replaced
            .stage_remove()
            .expect_err("stage_remove must reject non-directory credentials_dir");
        assert_eq!(non_dir_err.code, ErrorCode::AuthDenied);
        fs::remove_file(&paths.credentials_dir).unwrap();

        fs::rename(&moved_dir, &paths.credentials_dir).unwrap();
        fs::set_permissions(&paths.credentials_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let perms_err = rem_replaced
            .stage_remove()
            .expect_err("stage_remove must reject unsafe 0755 credentials_dir");
        assert_eq!(perms_err.code, ErrorCode::AuthDenied);
        fs::set_permissions(&paths.credentials_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // 3. Delete credentials_dir between stage_remove and try_restore (and Drop) -> fails closed
        //    and NEVER recreates credentials_dir.
        {
            let mut rem_restore =
                PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
            assert!(rem_restore.stage_remove().unwrap());
            fs::remove_dir_all(&paths.credentials_dir).unwrap();
            let restore_err = rem_restore
                .try_restore()
                .expect_err("try_restore must fail closed when credentials_dir was deleted");
            assert_eq!(restore_err.code, ErrorCode::StoreFailure);
            assert_eq!(
                fs::symlink_metadata(&paths.credentials_dir)
                    .expect_err("credentials_dir must NOT be recreated by try_restore")
                    .kind(),
                std::io::ErrorKind::NotFound
            );
        }
        assert_eq!(
            fs::symlink_metadata(&paths.credentials_dir)
                .expect_err("credentials_dir must NOT be recreated on Drop")
                .kind(),
            std::io::ErrorKind::NotFound
        );

        // 4. Delete credentials_dir between stage_remove and try_finish_committed -> fails closed
        //    and NEVER recreates credentials_dir.
        paths.ensure_private_dirs().unwrap();
        fs::write(&tok_path, format!("{tok_hex}\n")).unwrap();
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut rem_finish = PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        assert!(rem_finish.stage_remove().unwrap());
        fs::remove_dir_all(&paths.credentials_dir).unwrap();
        let finish_err = rem_finish
            .try_finish_committed()
            .expect_err("try_finish_committed must fail closed when credentials_dir was deleted");
        assert_eq!(finish_err.code, ErrorCode::StoreFailure);
        assert_eq!(
            fs::symlink_metadata(&paths.credentials_dir)
                .expect_err("credentials_dir must NOT be recreated by try_finish_committed")
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[test]
    fn s1_read_credential_file_refuses_retained_0644_token_after_store_recovery() {
        let tmp = tempfile::TempDir::new().unwrap();
        let paths = test_runtime_paths(tmp.path());
        paths.ensure_private_dirs().unwrap();

        let tok_hex = "2222222222222222222222222222222222222222222222222222222222222222";
        let hash = patmat_store::sha256_bytes(tok_hex.as_bytes());
        {
            let mut store = patmat_store::Store::open(&paths.state_dir, 1_000).unwrap();
            store
                .upsert_management_client(
                    "claude-desktop",
                    "desktop",
                    "Claude Desktop",
                    r#"{"version":2}"#,
                    &hash,
                    1_000,
                )
                .unwrap();
        }
        let tok_path = credential_file_path(&paths, "claude-desktop");
        fs::write(&tok_path, format!("{tok_hex}\n")).unwrap();
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o644)).unwrap();

        // Store startup recovery retains the 0644 token and emits a sanitized anomaly.
        let store = patmat_store::Store::open(&paths.state_dir, 2_000).unwrap();
        assert!(tok_path.exists());
        assert_eq!(store.credential_recovery_anomalies().len(), 1);
        assert!(!store.credential_recovery_anomalies()[0].restored_from_backup);

        // Runtime read_credential_file explicitly refuses the retained 0644 credential.
        let err = read_credential_file(&paths, "claude-desktop")
            .expect_err("read_credential_file must refuse retained 0644 token");
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(
            err.message.contains("unsafe permissions 0644"),
            "unexpected error message: {}",
            err.message
        );
    }
}

#[cfg(test)]
mod cross_platform_credential_tests {
    use super::*;

    #[test]
    fn credential_matches_constant_time_compares_full_secret_bytes() {
        let tok_a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let tok_a_copy = tok_a.to_string();
        let tok_diff_first = "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let tok_diff_last = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";
        let tok_short = &tok_a[..63];

        assert!(credential_matches_constant_time(tok_a, &tok_a_copy));
        assert!(!credential_matches_constant_time(tok_a, tok_diff_first));
        assert!(!credential_matches_constant_time(tok_a, tok_diff_last));
        assert!(!credential_matches_constant_time(tok_a, tok_short));
        assert!(!credential_matches_constant_time(tok_a, ""));
    }
}

#[cfg(all(test, windows))]
mod windows_credential_removal_tests {
    use super::*;

    fn test_windows_runtime_paths(root: &Path) -> RuntimePaths {
        let state_dir = root.join("state");
        let runtime_dir = root.join("run");
        let uid = crate::paths::effective_uid();
        RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: root.join("config"),
            socket_path: runtime_dir.join("patmatd.sock"),
            state_dir,
            runtime_dir,
            test_mode: true,
            uid,
        }
    }

    #[test]
    fn windows_prepared_credential_removal_survives_rename_and_rejects_tampering() {
        let tmp = tempfile::TempDir::new().unwrap();
        let paths = test_windows_runtime_paths(tmp.path());
        paths.ensure_private_dirs().unwrap();

        let tok_hex = "4444444444444444444444444444444444444444444444444444444444444444";
        let tok_path = write_credential_file(&paths, "claude-desktop", tok_hex).unwrap();
        let backup_path = credential_backup_path(&paths, "claude-desktop");

        // 1. Normal revoke -> rollback restores token cleanly even though stage_remove updates dir mtime.
        let mut rem_rollback =
            PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        assert!(rem_rollback.stage_remove().unwrap());
        assert!(!tok_path.exists());
        assert!(backup_path.exists());
        rem_rollback.try_restore().unwrap();
        assert_eq!(
            read_credential_file(&paths, "claude-desktop").unwrap(),
            tok_hex
        );
        assert!(!backup_path.exists());

        // 2. Normal revoke -> commit cleans up staged backup cleanly.
        let mut rem_commit = PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        assert!(rem_commit.stage_remove().unwrap());
        rem_commit.try_finish_committed().unwrap();
        assert!(!tok_path.exists());
        assert!(!backup_path.exists());

        // 3. Replaced backup file between stage_remove and try_restore is rejected with AuthDenied.
        write_credential_file(&paths, "claude-desktop", tok_hex).unwrap();
        let mut rem_bad_bak = PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        assert!(rem_bad_bak.stage_remove().unwrap());
        let moved_bak = tmp.path().join("moved-bak");
        fs::rename(&backup_path, &moved_bak).unwrap();
        fs::write(&backup_path, "replacement-backup\n").unwrap();
        patmat::sys_windows::apply_owner_only_dacl(&backup_path).unwrap();
        let err = rem_bad_bak
            .try_restore()
            .expect_err("replaced backup identity must be rejected");
        assert_eq!(err.code, ErrorCode::AuthDenied);
        rem_bad_bak.restore();
        assert_eq!(
            rem_bad_bak.last_error().map(|e| e.code),
            Some(ErrorCode::AuthDenied)
        );
        fs::remove_file(&backup_path).unwrap();

        // 4. Replaced credentials_dir between prepare and stage_remove is rejected with AuthDenied.
        write_credential_file(&paths, "claude-desktop", tok_hex).unwrap();
        let mut rem_dir_swap =
            PreparedCredentialRemoval::prepare(&paths, "claude-desktop").unwrap();
        let moved_dir = tmp.path().join("moved-creds");
        fs::rename(&paths.credentials_dir, &moved_dir).unwrap();
        patmat::sys_windows::ensure_private_dir_windows(&paths.credentials_dir).unwrap();
        let swap_err = rem_dir_swap
            .stage_remove()
            .expect_err("replaced credentials_dir identity must be rejected");
        assert_eq!(swap_err.code, ErrorCode::AuthDenied);

        // 5. Deleted credentials_dir fails closed with StoreFailure without recreating it.
        fs::remove_dir_all(&paths.credentials_dir).unwrap();
        let del_err = rem_dir_swap
            .stage_remove()
            .expect_err("deleted credentials_dir must fail closed");
        assert_eq!(del_err.code, ErrorCode::StoreFailure);
        assert!(
            !paths.credentials_dir.exists(),
            "stage_remove must never recreate a deleted credentials_dir"
        );
    }
}
