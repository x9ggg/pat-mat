//! Windows OS, filesystem ACL, single-instance lock, logon-session, and process inspection
//! primitives (Issue #51; ADR 0004, ADR 0005, ADR 0009).
//!
//! Architecture:
//! - Pure cross-platform policy helpers (SID validation, owner-only SDDL generation, DACL audit,
//!   deterministic Named Pipe / Mutex naming, FILETIME conversion, and Windows user directory
//!   resolution) compile on ALL platforms so unit and integration tests verify every security
//!   invariant even on non-Windows hosts.
//! - Native Win32 FFI implementations compile strictly under `#[cfg(windows)]` with zero extra
//!   Cargo dependencies (linking standard Windows system libraries `kernel32` and `advapi32`).

use std::path::{Path, PathBuf};

#[cfg(any(windows, test))]
use patmat_core::error::ErrorCode;
use patmat_core::error::PatmatError;
use patmat_core::ids::hex;
use patmat_core::windows_file_identity::WindowsInspectedObject;
#[cfg(any(windows, test))]
use patmat_core::windows_file_identity::{
    WindowsFileIdentity, WindowsIdentityError, WindowsObjectKind, verify_identity_matches,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// LocalSystem well-known Windows SID (`SY`), permitted alongside the owning user in protected
/// owner-only DACLs so Windows OS services / backup / cleanup do not deadlock while still blocking
/// all other local users and groups.
pub const WINDOWS_SYSTEM_SID: &str = "S-1-5-18";

/// Well-known broad Windows group SIDs that MUST NEVER hold Allow ACEs on private patmat files,
/// directories, or Named Pipes.
pub const FORBIDDEN_BROAD_SIDS: &[&str] = &[
    "S-1-1-0",      // Everyone (WD)
    "S-1-5-11",     // Authenticated Users (AU)
    "S-1-5-32-545", // BUILTIN\Users (BU)
    "S-1-5-32-546", // BUILTIN\Guests
    "S-1-5-7",      // Anonymous Logon
];

/// Difference between Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01) in 100-ns
/// ticks (`11_644_473_600` seconds * `10_000_000`).
pub const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;

/// Win32 process creation flags for detached background daemon startup:
/// `CREATE_NEW_PROCESS_GROUP (0x200) | DETACHED_PROCESS (0x8) | CREATE_NO_WINDOW (0x0800_0000)`.
pub const DETACHED_DAEMON_CREATION_FLAGS: u32 = 0x0000_0200 | 0x0000_0008 | 0x0800_0000;

/// Resolved standard per-user Windows directories for configuration, private daemon state,
/// runtime IPC metadata, and per-user login startup items.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsUserDirs {
    pub home_dir: PathBuf,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub startup_dir: PathBuf,
}

/// Resolve Windows per-user directories from `%USERPROFILE%`, `%APPDATA%`, and `%LOCALAPPDATA%`.
///
/// Separates roaming user config (`%APPDATA%\patmat`) from machine-local daemon state
/// (`%LOCALAPPDATA%\patmat\state`) and runtime files (`%LOCALAPPDATA%\patmat\run`), while keeping
/// the Startup folder under `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`.
pub fn windows_user_dirs_from_env(
    userprofile: Option<&str>,
    appdata: Option<&str>,
    localappdata: Option<&str>,
) -> Option<WindowsUserDirs> {
    let home = userprofile
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)?;
    let roaming = appdata
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("AppData").join("Roaming"));
    let local = localappdata
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("AppData").join("Local"));

    Some(WindowsUserDirs {
        config_dir: roaming.join("patmat"),
        state_dir: local.join("patmat").join("state"),
        runtime_dir: local.join("patmat").join("run"),
        startup_dir: roaming
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup"),
        home_dir: home,
    })
}

/// Strictly validate a canonical Windows string SID (`S-1-<authority>-<subauth>...`) so untrusted
/// strings can never inject SDDL syntax characters (`(`, `)`, `;`, whitespace, etc.).
pub fn validate_windows_sid(sid: &str) -> Result<(), String> {
    let trimmed = sid.trim();
    if trimmed != sid || trimmed.is_empty() || trimmed.len() > 184 {
        return Err("invalid Windows SID length or surrounding whitespace".to_string());
    }
    let Some(rest) = trimmed.strip_prefix("S-1-") else {
        return Err(format!("Windows SID '{sid}' must start with 'S-1-'"));
    };
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() < 2 {
        return Err(format!(
            "Windows SID '{sid}' must include authority and at least one sub-authority"
        ));
    }
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "Windows SID '{sid}' contains non-numeric component"
            ));
        }
    }
    Ok(())
}

/// Derive a deterministic non-zero `u32` user identifier from a validated Windows user SID so
/// shared `RuntimePaths.uid` / `PeerCreds.uid` equality checks remain consistent on Windows.
pub fn stable_uid_from_sid(sid: &str) -> u32 {
    let digest = Sha256::digest(sid.as_bytes());
    let raw = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    if raw == 0 { 1 } else { raw }
}

/// Build a protected owner-only SDDL string (`D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)`) granting
/// Generic All strictly to the owning user SID and LocalSystem while blocking inherited ACEs.
pub fn build_owner_only_sddl(user_sid: &str) -> Result<String, String> {
    validate_windows_sid(user_sid)?;
    if FORBIDDEN_BROAD_SIDS.contains(&user_sid) {
        return Err(format!(
            "refusing broad group SID '{user_sid}' as owner-only DACL principal"
        ));
    }
    Ok(format!("D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)"))
}

/// Build a full self-relative owner-and-DACL SDDL string
/// (`O:{user_sid}D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)`) that explicitly binds the object owner to
/// `TokenUser` (`user_sid`) alongside the protected owner-only DACL.
///
/// Explicit `O:{user_sid}` is required for elevated Windows Administrator tokens whose default
/// `TokenOwner` is `BUILTIN\Administrators` (`S-1-5-32-544`) rather than `TokenUser`; without an
/// explicit Owner SID, newly created NTFS objects inherit `S-1-5-32-544` as owner and fail strict
/// `audit_owner_only_dacl` verification.
pub fn build_owner_and_dacl_sddl(user_sid: &str) -> Result<String, String> {
    let dacl = build_owner_only_sddl(user_sid)?;
    Ok(format!("O:{user_sid}{dacl}"))
}

/// Simplified ACE classification used by [`audit_owner_only_dacl`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsAceType {
    Allow,
    Deny,
    Unknown,
}

/// One parsed Windows DACL Access Control Entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsDaclAce {
    pub ace_type: WindowsAceType,
    pub trustee_sid: String,
    pub access_mask: u32,
}

/// Result of auditing a Windows object's owner SID and DACL for strict owner-only isolation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsDaclAudit {
    pub ok: bool,
    pub owner_matches: bool,
    pub protected_dacl: bool,
    pub rejected_trustees: Vec<String>,
    pub reason: Option<String>,
}

/// Audit a Windows file, directory, or Named Pipe security descriptor to verify:
/// 1. Owner SID equals `expected_user_sid`.
/// 2. DACL is protected (`SE_DACL_PROTECTED` -> no inherited broad ACEs).
/// 3. At least one Allow ACE exists for `expected_user_sid`.
/// 4. NO Allow ACE (and no Unknown ACE) grants access to any trustee other than
///    `expected_user_sid` or `S-1-5-18` (LocalSystem).
pub fn audit_owner_only_dacl(
    owner_sid: &str,
    expected_user_sid: &str,
    protected_dacl: bool,
    aces: &[WindowsDaclAce],
) -> WindowsDaclAudit {
    if let Err(msg) = validate_windows_sid(expected_user_sid) {
        return WindowsDaclAudit {
            ok: false,
            owner_matches: false,
            protected_dacl,
            rejected_trustees: Vec::new(),
            reason: Some(msg),
        };
    }
    let owner_matches = owner_sid == expected_user_sid;
    if !owner_matches {
        return WindowsDaclAudit {
            ok: false,
            owner_matches: false,
            protected_dacl,
            rejected_trustees: vec![owner_sid.to_string()],
            reason: Some(format!(
                "object owner SID '{owner_sid}' does not match expected user SID '{expected_user_sid}'"
            )),
        };
    }
    if !protected_dacl {
        return WindowsDaclAudit {
            ok: false,
            owner_matches: true,
            protected_dacl: false,
            rejected_trustees: Vec::new(),
            reason: Some(
                "DACL is not protected (SE_DACL_PROTECTED missing); inherited group/world permissions may apply"
                    .to_string(),
            ),
        };
    }

    let mut has_owner_allow = false;
    let mut rejected = Vec::new();
    for ace in aces {
        match ace.ace_type {
            WindowsAceType::Allow => {
                if ace.trustee_sid == expected_user_sid {
                    has_owner_allow = true;
                } else if ace.trustee_sid == WINDOWS_SYSTEM_SID {
                    // LocalSystem is permitted alongside owner.
                } else if !rejected.contains(&ace.trustee_sid) {
                    rejected.push(ace.trustee_sid.clone());
                }
            }
            WindowsAceType::Deny => {
                // Explicit Deny ACEs narrow access rather than widening it.
            }
            WindowsAceType::Unknown => {
                if !rejected.contains(&ace.trustee_sid) {
                    rejected.push(ace.trustee_sid.clone());
                }
            }
        }
    }

    if !rejected.is_empty() {
        return WindowsDaclAudit {
            ok: false,
            owner_matches: true,
            protected_dacl: true,
            reason: Some(format!(
                "DACL permits unauthorized trustees: {}",
                rejected.join(", ")
            )),
            rejected_trustees: rejected,
        };
    }
    if !has_owner_allow {
        return WindowsDaclAudit {
            ok: false,
            owner_matches: true,
            protected_dacl: true,
            rejected_trustees: Vec::new(),
            reason: Some("DACL does not grant access to expected owner SID".to_string()),
        };
    }

    WindowsDaclAudit {
        ok: true,
        owner_matches: true,
        protected_dacl: true,
        rejected_trustees: Vec::new(),
        reason: None,
    }
}

/// Normalize a path string into a case-folded slash-normalized canonical key for deterministic
/// Windows Named Pipe and Mutex derivation across `\` vs `/` and case variations.
pub fn normalize_windows_key_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
        .unwrap_or(&raw);
    trimmed
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

/// Deterministically derive a per-user, per-endpoint Windows Named Pipe path
/// (`\\.\pipe\patmat-<32hex>`) from the logical socket/runtime path and user scope (SID or UID).
pub fn derive_windows_pipe_name(socket_path: &Path, user_scope: &str) -> String {
    let norm = normalize_windows_key_path(socket_path);
    let mut hasher = Sha256::new();
    hasher.update(b"patmat-win-pipe-v1\0");
    hasher.update(user_scope.as_bytes());
    hasher.update(b"\0");
    hasher.update(norm.as_bytes());
    let digest = hex(&hasher.finalize());
    format!(r"\\.\pipe\patmat-{}", &digest[..32])
}

/// Deterministically derive a per-user Windows Local session Mutex name
/// (`Local\patmat-lock-<32hex>`) for single-instance daemon wake arbitration.
pub fn derive_windows_mutex_name(lock_path: &Path, user_scope: &str) -> String {
    let norm = normalize_windows_key_path(lock_path);
    let mut hasher = Sha256::new();
    hasher.update(b"patmat-win-mutex-v1\0");
    hasher.update(user_scope.as_bytes());
    hasher.update(b"\0");
    hasher.update(norm.as_bytes());
    let digest = hex(&hasher.finalize());
    format!(r"Local\patmat-lock-{}", &digest[..32])
}

/// Convert a Windows FILETIME (100-ns ticks since 1601-01-01 UTC) to Unix epoch microseconds.
pub const fn filetime_100ns_to_unix_us(filetime_100ns: u64) -> u64 {
    filetime_100ns.saturating_sub(WINDOWS_TO_UNIX_EPOCH_100NS) / 10
}

// =============================================================================
// Structured Windows Private-Object Types & Cross-Platform Verified Orchestration
// (FIX-21; reused by service.rs, paths.rs, and downstream daemon/dsh/lifecycle.rs)
// =============================================================================

/// Structured error returned by Windows private directory creation/verification so callers like
/// `paths.rs` can distinguish genuine OS I/O errors from security/integrity rejections (symlinks,
/// reparse points, broad DACLs, wrong owner, wrong object kind, or identity swaps).
#[derive(Debug)]
pub enum WindowsPrivateDirError {
    OsIo {
        io: std::io::Error,
        error: PatmatError,
    },
    Integrity(PatmatError),
}

impl WindowsPrivateDirError {
    pub fn into_patmat_error(self) -> PatmatError {
        match self {
            Self::OsIo { error, .. } | Self::Integrity(error) => error,
        }
    }
}

/// An open Windows regular disk file whose handle has passed non-reparse, regular-file,
/// stable kernel-identity, and strict owner-only DACL verification.
#[derive(Debug)]
pub struct WindowsVerifiedFile {
    pub file: std::fs::File,
    pub inspected: WindowsInspectedObject,
}

#[cfg(any(windows, test))]
fn is_filesystem_root_or_empty(path: &Path) -> bool {
    path.as_os_str().is_empty() || path.parent().is_none()
}

#[cfg(any(windows, test))]
fn normalize_private_object_path(path: &Path, stage: &'static str) -> Result<PathBuf, PatmatError> {
    if path.as_os_str().is_empty() {
        return Err(
            PatmatError::new(ErrorCode::InvalidArgument, "private path must not be empty")
                .with_stage(stage),
        );
    }
    if path.to_string_lossy().contains('\0') {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "private path must not contain NUL bytes",
        )
        .with_stage(stage));
    }
    let mut cleaned = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "refusing private path containing '..' traversal: {}",
                        path.display()
                    ),
                )
                .with_stage(stage));
            }
            std::path::Component::CurDir => continue,
            other => cleaned.push(other.as_os_str()),
        }
    }
    if cleaned.as_os_str().is_empty() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("private path resolves to empty path: {}", path.display()),
        )
        .with_stage(stage));
    }
    Ok(cleaned)
}

#[cfg(any(windows, test))]
trait PrivateObjectOps {
    type FileHandle;

    fn inspect_dir(&mut self, path: &Path) -> Result<WindowsInspectedObject, WindowsIdentityError>;

    fn verify_dir_owner_only_bound(
        &mut self,
        path: &Path,
        expected_identity: WindowsFileIdentity,
        stage: &'static str,
    ) -> Result<(), PatmatError>;

    fn create_dir_new(&mut self, path: &Path) -> std::io::Result<()>;

    fn protect_and_verify_new_dir(
        &mut self,
        path: &Path,
        expected_identity: WindowsFileIdentity,
        stage: &'static str,
    ) -> Result<(), PatmatError>;

    fn remove_empty_dir_if_identity_matches(
        &mut self,
        path: &Path,
        expected: WindowsFileIdentity,
    ) -> Result<bool, WindowsIdentityError>;

    fn create_file_new_exclusive(
        &mut self,
        path: &Path,
        stage: &'static str,
    ) -> Result<(Self::FileHandle, WindowsInspectedObject), PatmatError>;

    fn protect_and_verify_new_file(
        &mut self,
        file: &Self::FileHandle,
        path: &Path,
        expected_identity: WindowsFileIdentity,
        stage: &'static str,
    ) -> Result<(), PatmatError>;

    fn write_all_to_file(
        &mut self,
        file: &mut Self::FileHandle,
        bytes: &[u8],
        sync: bool,
    ) -> std::io::Result<()>;

    fn close_file(&mut self, file: Self::FileHandle) {
        drop(file);
    }

    fn remove_regular_file_if_identity_matches(
        &mut self,
        path: &Path,
        expected: WindowsFileIdentity,
    ) -> Result<bool, WindowsIdentityError>;

    fn open_existing_file_no_reparse(
        &mut self,
        path: &Path,
    ) -> Result<(Self::FileHandle, WindowsInspectedObject), WindowsIdentityError>;

    fn verify_open_file_owner_only_bound(
        &mut self,
        file: &Self::FileHandle,
        path: &Path,
        expected_identity: WindowsFileIdentity,
        stage: &'static str,
    ) -> Result<(), PatmatError>;

    fn read_file_bounded(
        &mut self,
        file: &mut Self::FileHandle,
        max_bytes: u64,
    ) -> std::io::Result<Vec<u8>>;
}

#[cfg(any(windows, test))]
fn rollback_created_dirs<O: PrivateObjectOps>(
    ops: &mut O,
    created_stack: Vec<(PathBuf, WindowsFileIdentity)>,
) {
    for (created_path, created_id) in created_stack.into_iter().rev() {
        let _ = ops.remove_empty_dir_if_identity_matches(&created_path, created_id);
    }
}

#[cfg(any(windows, test))]
fn verify_existing_ancestors_for_dir<O: PrivateObjectOps>(
    ops: &mut O,
    start_above: &Path,
    requested: &Path,
    stage: &'static str,
) -> Result<(), WindowsPrivateDirError> {
    let mut anc = start_above.parent();
    while let Some(a) = anc {
        if is_filesystem_root_or_empty(a) {
            break;
        }
        match ops.inspect_dir(a) {
            Ok(_) => anc = a.parent(),
            Err(WindowsIdentityError::ReparsePoint) => {
                return Err(WindowsPrivateDirError::Integrity(
                    PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "refusing symlink/reparse ancestor directory {}",
                            a.display()
                        ),
                    )
                    .with_stage(stage),
                ));
            }
            Err(WindowsIdentityError::WrongObjectKind { .. }) => {
                return Err(WindowsPrivateDirError::OsIo {
                    io: std::io::Error::new(
                        std::io::ErrorKind::NotADirectory,
                        format!("ancestor {} is not a directory", a.display()),
                    ),
                    error: PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!(
                            "failed to create directory {}: ancestor {} is not a directory",
                            requested.display(),
                            a.display()
                        ),
                    )
                    .with_stage(stage),
                });
            }
            Err(
                WindowsIdentityError::UnstableIdentity
                | WindowsIdentityError::IdentityMismatch { .. },
            ) => {
                return Err(WindowsPrivateDirError::Integrity(
                    PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "ancestor directory {} failed identity verification",
                            a.display()
                        ),
                    )
                    .with_stage(stage),
                ));
            }
            Err(WindowsIdentityError::NotFound) => {
                return Err(WindowsPrivateDirError::OsIo {
                    io: std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("ancestor {} disappeared during verification", a.display()),
                    ),
                    error: PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("ancestor {} disappeared during verification", a.display()),
                    )
                    .with_stage(stage),
                });
            }
            Err(WindowsIdentityError::Io(io)) => {
                return Err(WindowsPrivateDirError::OsIo {
                    error: PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("cannot inspect ancestor {}: {io}", a.display()),
                    )
                    .with_stage(stage),
                    io,
                });
            }
        }
    }
    Ok(())
}

/// Core private directory creation state machine:
/// - Rejects `..`, NUL, and filesystem roots.
/// - Inspects existing ancestors and leaf without following reparse points.
/// - Never calls plain `create_dir_all` for missing sensitive parent directories: creates every
///   missing component top-down with owner-only `SECURITY_ATTRIBUTES`, verifies handle-bound
///   type/DACL/identity, and re-verifies full type/DACL/identity on `AlreadyExists`.
/// - Returns `(leaf_inspected, created_stack)` where `created_stack` contains ONLY directories
///   newly created by this call in top-down creation order (strictly excluding pre-existing
///   directories and directories that raced with `AlreadyExists`).
/// - On any failure, rolls back ONLY newly-created directories in reverse order strictly when
///   their kernel identity still matches (never deleting pre-existing or swapped objects).
#[cfg(any(windows, test))]
fn ensure_private_dir_with_ops<O: PrivateObjectOps>(
    ops: &mut O,
    path: &Path,
    stage: &'static str,
) -> Result<(WindowsInspectedObject, Vec<(PathBuf, WindowsFileIdentity)>), WindowsPrivateDirError> {
    let cleaned =
        normalize_private_object_path(path, stage).map_err(WindowsPrivateDirError::Integrity)?;
    if is_filesystem_root_or_empty(&cleaned) {
        return Err(WindowsPrivateDirError::Integrity(
            PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "cannot use filesystem root as private directory: {}",
                    cleaned.display()
                ),
            )
            .with_stage(stage),
        ));
    }

    let mut to_create: Vec<PathBuf> = Vec::new();
    let mut cur: &Path = &cleaned;
    let mut leaf_existing: Option<WindowsInspectedObject> = None;
    let mut deepest_existing_dir: Option<(PathBuf, WindowsFileIdentity)> = None;

    loop {
        if is_filesystem_root_or_empty(cur) {
            break;
        }
        match ops.inspect_dir(cur) {
            Ok(inspected) => {
                verify_existing_ancestors_for_dir(ops, cur, &cleaned, stage)?;
                if cur == cleaned {
                    leaf_existing = Some(inspected);
                } else {
                    deepest_existing_dir = Some((cur.to_path_buf(), inspected.identity));
                }
                break;
            }
            Err(WindowsIdentityError::NotFound) => {
                to_create.push(cur.to_path_buf());
                match cur.parent() {
                    Some(parent) => cur = parent,
                    None => break,
                }
            }
            Err(WindowsIdentityError::ReparsePoint) => {
                return Err(WindowsPrivateDirError::Integrity(
                    PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!("refusing symlink/reparse directory {}", cur.display()),
                    )
                    .with_stage(stage),
                ));
            }
            Err(WindowsIdentityError::WrongObjectKind { .. }) => {
                if cur == cleaned {
                    return Err(WindowsPrivateDirError::Integrity(
                        PatmatError::new(
                            ErrorCode::DaemonUnavailable,
                            format!("path {} exists and is not a directory", cur.display()),
                        )
                        .with_stage(stage),
                    ));
                }
                return Err(WindowsPrivateDirError::OsIo {
                    io: std::io::Error::new(
                        std::io::ErrorKind::NotADirectory,
                        format!("parent path {} is not a directory", cur.display()),
                    ),
                    error: PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!(
                            "failed to create directory {}: parent {} is not a directory",
                            cleaned.display(),
                            cur.display()
                        ),
                    )
                    .with_stage(stage),
                });
            }
            Err(
                WindowsIdentityError::UnstableIdentity
                | WindowsIdentityError::IdentityMismatch { .. },
            ) => {
                return Err(WindowsPrivateDirError::Integrity(
                    PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!("directory {} failed identity verification", cur.display()),
                    )
                    .with_stage(stage),
                ));
            }
            Err(WindowsIdentityError::Io(io)) => {
                return Err(WindowsPrivateDirError::OsIo {
                    error: PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("cannot inspect {}: {io}", cur.display()),
                    )
                    .with_stage(stage),
                    io,
                });
            }
        }
    }

    if let Some(inspected) = leaf_existing {
        ops.verify_dir_owner_only_bound(&cleaned, inspected.identity, stage)
            .map_err(WindowsPrivateDirError::Integrity)?;
        return Ok((inspected, Vec::new()));
    }

    to_create.reverse();
    let mut created_stack: Vec<(PathBuf, WindowsFileIdentity)> = Vec::new();
    let mut last_inspected: Option<WindowsInspectedObject> = None;

    for dir in to_create {
        match ops.create_dir_new(&dir) {
            Ok(()) => {
                let created = match ops.inspect_dir(&dir) {
                    Ok(info) => info,
                    Err(err) => {
                        rollback_created_dirs(ops, created_stack);
                        return Err(WindowsPrivateDirError::Integrity(
                            PatmatError::new(
                                ErrorCode::AuthDenied,
                                format!(
                                    "cannot verify newly created directory {}: {err}",
                                    dir.display()
                                ),
                            )
                            .with_stage(stage),
                        ));
                    }
                };
                created_stack.push((dir.clone(), created.identity));
                if let Err(err) = ops.protect_and_verify_new_dir(&dir, created.identity, stage) {
                    rollback_created_dirs(ops, created_stack);
                    return Err(WindowsPrivateDirError::Integrity(err));
                }
                last_inspected = Some(created);
            }
            Err(io) if io.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = match ops.inspect_dir(&dir) {
                    Ok(info) => info,
                    Err(err) => {
                        rollback_created_dirs(ops, created_stack);
                        return Err(WindowsPrivateDirError::Integrity(
                            PatmatError::new(
                                ErrorCode::AuthDenied,
                                format!(
                                    "concurrently created directory {} failed type/reparse verification: {err}",
                                    dir.display()
                                ),
                            )
                            .with_stage(stage),
                        ));
                    }
                };
                if let Err(err) = ops.verify_dir_owner_only_bound(&dir, existing.identity, stage) {
                    rollback_created_dirs(ops, created_stack);
                    return Err(WindowsPrivateDirError::Integrity(err));
                }
                last_inspected = Some(existing);
            }
            Err(io) => {
                rollback_created_dirs(ops, created_stack);
                let error = PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("failed to create directory {}: {io}", dir.display()),
                )
                .with_stage(stage);
                if io.raw_os_error().is_some() {
                    return Err(WindowsPrivateDirError::OsIo { io, error });
                }
                return Err(WindowsPrivateDirError::Integrity(error));
            }
        }
    }

    if let Some((base_path, base_id)) = deepest_existing_dir {
        let base_ok = ops
            .inspect_dir(&base_path)
            .and_then(|now| verify_identity_matches(base_id, now.identity));
        if let Err(err) = base_ok {
            rollback_created_dirs(ops, created_stack);
            return Err(WindowsPrivateDirError::Integrity(
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "ancestor directory {} changed identity during private directory creation: {err}",
                        base_path.display()
                    ),
                )
                .with_stage(stage),
            ));
        }
    }

    let inspected = last_inspected.ok_or_else(|| {
        WindowsPrivateDirError::Integrity(
            PatmatError::new(
                ErrorCode::InternalError,
                format!("no directory verified for {}", cleaned.display()),
            )
            .with_stage(stage),
        )
    })?;
    Ok((inspected, created_stack))
}

/// Core exclusive new private file creation state machine:
/// - Verifies ancestors contain no reparse points and parent is an existing disk directory.
/// - Creates brand-new empty file exclusively (`CREATE_NEW`) with owner-only `SECURITY_ATTRIBUTES`.
/// - Applies and verifies handle-bound owner-only DACL, non-reparse regular-file identity, and
///   path/parent identity BEFORE returning the handle (so zero bytes are ever written before
///   full protection is verified).
/// - On any protection or identity failure, closes the handle and removes ONLY if on-disk
///   identity matches the created object (never deleting a swapped target).
#[cfg(any(windows, test))]
fn create_private_file_exclusive_with_ops<O: PrivateObjectOps>(
    ops: &mut O,
    path: &Path,
    stage: &'static str,
) -> Result<(O::FileHandle, WindowsInspectedObject), PatmatError> {
    let cleaned = normalize_private_object_path(path, stage)?;
    if is_filesystem_root_or_empty(&cleaned) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("invalid private file path: {}", cleaned.display()),
        )
        .with_stage(stage));
    }
    let parent = cleaned.parent().ok_or_else(|| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("private file path {} has no parent", cleaned.display()),
        )
        .with_stage(stage)
    })?;

    let mut parent_identity: Option<WindowsFileIdentity> = None;
    let mut anc: Option<&Path> = Some(parent);
    while let Some(a) = anc {
        if is_filesystem_root_or_empty(a) {
            break;
        }
        match ops.inspect_dir(a) {
            Ok(info) => {
                if a == parent {
                    parent_identity = Some(info.identity);
                }
                anc = a.parent();
            }
            Err(WindowsIdentityError::ReparsePoint) => {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "refusing symlink/reparse ancestor directory {}",
                        a.display()
                    ),
                )
                .with_stage(stage));
            }
            Err(WindowsIdentityError::WrongObjectKind { .. }) => {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("ancestor {} is not a directory", a.display()),
                )
                .with_stage(stage));
            }
            Err(WindowsIdentityError::NotFound) => {
                return Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("parent directory {} does not exist", a.display()),
                )
                .with_stage(stage));
            }
            Err(
                WindowsIdentityError::UnstableIdentity
                | WindowsIdentityError::IdentityMismatch { .. },
            ) => {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "ancestor directory {} failed identity verification",
                        a.display()
                    ),
                )
                .with_stage(stage));
            }
            Err(WindowsIdentityError::Io(io)) => {
                return Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("cannot inspect ancestor {}: {io}", a.display()),
                )
                .with_stage(stage));
            }
        }
    }

    let (file, inspected) = ops.create_file_new_exclusive(&cleaned, stage)?;
    let protect_res = ops
        .protect_and_verify_new_file(&file, &cleaned, inspected.identity, stage)
        .and_then(|()| {
            if let Some(expected_parent_id) = parent_identity {
                ops.inspect_dir(parent)
                    .and_then(|now| verify_identity_matches(expected_parent_id, now.identity))
                    .map_err(|err| {
                        PatmatError::new(
                            ErrorCode::AuthDenied,
                            format!(
                                "parent directory {} changed identity during private file creation: {err}",
                                parent.display()
                            ),
                        )
                        .with_stage(stage)
                    })?;
            }
            Ok(())
        });

    if let Err(err) = protect_res {
        ops.close_file(file);
        let _ = ops.remove_regular_file_if_identity_matches(&cleaned, inspected.identity);
        return Err(err);
    }

    Ok((file, inspected))
}

/// Core exclusive private file create + write + optional sync state machine.
/// Guarantees zero bytes written on protection failure and identity-matched rollback on any error.
#[cfg(any(windows, test))]
fn write_private_file_exclusive_with_ops<O: PrivateObjectOps>(
    ops: &mut O,
    path: &Path,
    bytes: &[u8],
    sync: bool,
    stage: &'static str,
) -> Result<WindowsInspectedObject, PatmatError> {
    let cleaned = normalize_private_object_path(path, stage)?;
    let (mut file, inspected) = create_private_file_exclusive_with_ops(ops, &cleaned, stage)?;
    if let Err(io) = ops.write_all_to_file(&mut file, bytes, sync) {
        ops.close_file(file);
        let _ = ops.remove_regular_file_if_identity_matches(&cleaned, inspected.identity);
        return Err(PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("failed to write {}: {io}", cleaned.display()),
        )
        .with_stage(stage));
    }
    ops.close_file(file);
    Ok(inspected)
}

/// Core handle-bound safe open of an existing private regular file:
/// - Verifies existing ancestors contain no reparse points (returning `Ok(None)` if an uncreated
///   parent is absent under clean non-reparse ancestors).
/// - Opens the leaf without following reparse points and inspects handle type/identity.
/// - Audits owner SID + protected owner-only DACL bound directly to the open handle and verifies
///   handle/path/parent identity match.
#[cfg(any(windows, test))]
fn open_existing_private_file_with_ops<O: PrivateObjectOps>(
    ops: &mut O,
    path: &Path,
    stage: &'static str,
) -> Result<Option<(O::FileHandle, WindowsInspectedObject)>, PatmatError> {
    let cleaned = normalize_private_object_path(path, stage)?;
    if is_filesystem_root_or_empty(&cleaned) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("invalid private file path: {}", cleaned.display()),
        )
        .with_stage(stage));
    }

    let mut parent_identity: Option<(&Path, WindowsFileIdentity)> = None;
    let mut missing_ancestor = false;
    let parent_opt = cleaned.parent();
    let mut anc = parent_opt;
    while let Some(a) = anc {
        if is_filesystem_root_or_empty(a) {
            break;
        }
        match ops.inspect_dir(a) {
            Ok(info) => {
                if !missing_ancestor && parent_opt == Some(a) {
                    parent_identity = Some((a, info.identity));
                }
                anc = a.parent();
            }
            Err(WindowsIdentityError::NotFound) => {
                missing_ancestor = true;
                anc = a.parent();
            }
            Err(WindowsIdentityError::ReparsePoint) => {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "refusing symlink/reparse ancestor directory {}",
                        a.display()
                    ),
                )
                .with_stage(stage));
            }
            Err(WindowsIdentityError::WrongObjectKind { .. }) => {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("ancestor {} is not a directory", a.display()),
                )
                .with_stage(stage));
            }
            Err(
                WindowsIdentityError::UnstableIdentity
                | WindowsIdentityError::IdentityMismatch { .. },
            ) => {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "ancestor directory {} failed identity verification",
                        a.display()
                    ),
                )
                .with_stage(stage));
            }
            Err(WindowsIdentityError::Io(io)) => {
                return Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("cannot inspect ancestor {}: {io}", a.display()),
                )
                .with_stage(stage));
            }
        }
    }

    if missing_ancestor {
        return Ok(None);
    }

    let (file, inspected) = match ops.open_existing_file_no_reparse(&cleaned) {
        Ok(pair) => pair,
        Err(WindowsIdentityError::NotFound) => return Ok(None),
        Err(WindowsIdentityError::ReparsePoint) => {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("refusing symlink/reparse point {}", cleaned.display()),
            )
            .with_stage(stage));
        }
        Err(WindowsIdentityError::WrongObjectKind { .. }) => {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("{} is not a regular file", cleaned.display()),
            )
            .with_stage(stage));
        }
        Err(
            WindowsIdentityError::UnstableIdentity | WindowsIdentityError::IdentityMismatch { .. },
        ) => {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("{} failed file identity verification", cleaned.display()),
            )
            .with_stage(stage));
        }
        Err(WindowsIdentityError::Io(io)) => {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to open {}: {io}", cleaned.display()),
            )
            .with_stage(stage));
        }
    };

    if let Err(err) =
        ops.verify_open_file_owner_only_bound(&file, &cleaned, inspected.identity, stage)
    {
        ops.close_file(file);
        return Err(err);
    }

    if let Some((parent_path, expected_parent_id)) = parent_identity {
        let parent_ok = ops
            .inspect_dir(parent_path)
            .and_then(|now| verify_identity_matches(expected_parent_id, now.identity));
        if let Err(err) = parent_ok {
            ops.close_file(file);
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "parent directory {} changed identity while opening {}: {err}",
                    parent_path.display(),
                    cleaned.display()
                ),
            )
            .with_stage(stage));
        }
    }

    Ok(Some((file, inspected)))
}

/// Core handle-bound safe bounded read of an existing private regular file.
#[cfg(any(windows, test))]
fn read_existing_private_file_bounded_with_ops<O: PrivateObjectOps>(
    ops: &mut O,
    path: &Path,
    max_bytes: u64,
    stage: &'static str,
) -> Result<Option<(Vec<u8>, WindowsInspectedObject)>, PatmatError> {
    let Some((mut file, inspected)) = open_existing_private_file_with_ops(ops, path, stage)? else {
        return Ok(None);
    };
    if inspected.file_size > max_bytes {
        ops.close_file(file);
        return Err(PatmatError::new(
            ErrorCode::MessageTooLarge,
            format!("{} exceeds max size ({max_bytes} bytes)", path.display()),
        )
        .with_stage(stage));
    }
    let read_res = ops.read_file_bounded(&mut file, max_bytes);
    ops.close_file(file);
    let bytes = read_res.map_err(|io| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("failed to read {}: {io}", path.display()),
        )
        .with_stage(stage)
    })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(PatmatError::new(
            ErrorCode::MessageTooLarge,
            format!("{} exceeds max size ({max_bytes} bytes)", path.display()),
        )
        .with_stage(stage));
    }
    Ok(Some((bytes, inspected)))
}

// =============================================================================
// Native Win32 FFI implementations (compiled strictly on `#[cfg(windows)]`)
// =============================================================================

#[cfg(windows)]
mod native {
    use super::*;
    use std::ffi::c_void;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::ptr;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};

    use patmat_core::windows_file_identity::{
        WIN32_FILE_TYPE_DISK, WIN32_FULL_SHARE_MODE, WIN32_INSPECT_OPEN_FLAGS,
        inspect_dir_identity, inspect_file_handle_identity, is_file_id_info_fallback_error,
        open_regular_file_no_reparse, remove_empty_dir_if_identity_matches,
        remove_regular_file_if_identity_matches, validate_windows_handle_attributes,
        verify_dir_identity, verify_regular_file_identity,
    };

    pub(crate) const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;
    pub(crate) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const FILE_GENERIC_WRITE_NO_OVERWRITE: u32 = 0x0012_0114;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const CREATE_NEW: u32 = 1;
    const OPEN_EXISTING: u32 = 3;
    const OPEN_ALWAYS: u32 = 4;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ID_INFO_CLASS: u32 = 18;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PATH_NOT_FOUND: i32 = 3;
    const ERROR_ALREADY_EXISTS: i32 = 183;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_INFORMATION_USER: u32 = 1;
    const TOKEN_INFORMATION_STATISTICS: u32 = 10;

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;

    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    const ERROR_IO_PENDING: i32 = 997;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
    const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
    const STILL_ACTIVE: u32 = 259;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;

    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    const FILE_TYPE_CHAR: u32 = 0x0002;

    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_ABANDONED: u32 = 0x0000_0080;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct FileTime {
        pub dw_low_date_time: u32,
        pub dw_high_date_time: u32,
    }

    impl FileTime {
        pub(crate) fn as_u64(self) -> u64 {
            ((self.dw_high_date_time as u64) << 32) | (self.dw_low_date_time as u64)
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Luid {
        low_part: u32,
        high_part: i32,
    }

    #[repr(C)]
    struct TokenUser {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process_handle: *mut c_void,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    #[repr(C)]
    struct TokenStatistics {
        token_id: Luid,
        authentication_id: Luid,
        expiration_time: i64,
        token_type: u32,
        impersonation_level: u32,
        dynamic_charged: u32,
        dynamic_available: u32,
        group_count: u32,
        privilege_count: u32,
        modified_id: Luid,
    }

    #[repr(C)]
    pub(crate) struct SecurityAttributes {
        pub n_length: u32,
        pub lp_security_descriptor: *mut c_void,
        pub b_inherit_handle: i32,
    }

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    struct AccessAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        _ft_creation_time: FileTime,
        _ft_last_access_time: FileTime,
        _ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        _n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[repr(C)]
    struct FileIdInfo {
        volume_serial_number: u64,
        file_id: [u8; 16],
    }

    const _: () = assert!(std::mem::size_of::<ByHandleFileInformation>() == 52);
    const _: () = assert!(std::mem::size_of::<FileIdInfo>() == 24);

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn CreateDirectoryW(
            lp_path_name: *const u16,
            lp_security_attributes: *const SecurityAttributes,
        ) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const SecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
        fn GetProcessTimes(
            h_process: *mut c_void,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Process32FirstW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn LockFileEx(
            h_file: *mut c_void,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn UnlockFileEx(
            h_file: *mut c_void,
            dw_reserved: u32,
            n_number_of_bytes_to_unlock_low: u32,
            n_number_of_bytes_to_unlock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn CreateMutexW(
            lp_mutex_attributes: *const SecurityAttributes,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> *mut c_void;
        fn ReleaseMutex(h_mutex: *mut c_void) -> i32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn GetHandleInformation(h_object: *mut c_void, lpdw_flags: *mut u32) -> i32;
        fn SetHandleInformation(h_object: *mut c_void, dw_mask: u32, dw_flags: u32) -> i32;
        fn GetFileType(h_file: *mut c_void) -> u32;
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFileInformationByHandleEx(
            h_file: *mut c_void,
            file_information_class: u32,
            lp_file_information: *mut c_void,
            dw_buffer_size: u32,
        ) -> i32;
        fn GetConsoleMode(h_console_handle: *mut c_void, lp_mode: *mut u32) -> i32;
        fn SetConsoleCtrlHandler(
            handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorOwner(
            p_security_descriptor: *mut c_void,
            p_owner: *mut *mut c_void,
            lpb_owner_defaulted: *mut i32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn GetSecurityDescriptorControl(
            p_security_descriptor: *mut c_void,
            p_control: *mut u16,
            lpdw_revision: *mut u32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetAclInformation(
            p_acl: *mut c_void,
            p_acl_information: *mut c_void,
            n_acl_information_length: u32,
            dw_acl_information_class: u32,
        ) -> i32;
        fn GetAce(p_acl: *mut c_void, dw_ace_index: u32, p_ace: *mut *mut c_void) -> i32;
    }

    pub(crate) struct OwnedHandle(pub *mut c_void);

    impl OwnedHandle {
        pub(crate) fn from_raw(h: *mut c_void) -> Option<Self> {
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(h))
            }
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub(crate) struct LocalAllocBuf(pub *mut c_void);

    impl Drop for LocalAllocBuf {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(crate) fn path_to_wide_null(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn path_to_wide_null_checked(path: &Path) -> io::Result<Vec<u16>> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows path contains interior NUL",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    fn open_dir_handle_no_reparse(
        path: &Path,
        desired_access: u32,
    ) -> Result<OwnedHandle, WindowsIdentityError> {
        let wide = path_to_wide_null_checked(path).map_err(WindowsIdentityError::Io)?;
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                WIN32_FULL_SHARE_MODE,
                ptr::null(),
                OPEN_EXISTING,
                WIN32_INSPECT_OPEN_FLAGS,
                ptr::null_mut(),
            )
        };
        if let Some(handle) = OwnedHandle::from_raw(raw) {
            return Ok(handle);
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(ERROR_FILE_NOT_FOUND) | Some(ERROR_PATH_NOT_FOUND)
        ) {
            Err(WindowsIdentityError::NotFound)
        } else {
            Err(WindowsIdentityError::Io(err))
        }
    }

    fn inspect_dir_handle_raw(
        handle: *mut c_void,
    ) -> Result<WindowsInspectedObject, WindowsIdentityError> {
        let file_type = unsafe { GetFileType(handle) };
        let mut info: ByHandleFileInformation = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle, &raw mut info) } == 0 {
            let err = io::Error::last_os_error();
            if file_type != WIN32_FILE_TYPE_DISK {
                return Err(WindowsIdentityError::WrongObjectKind {
                    expected: WindowsObjectKind::Directory,
                    actual_attributes: 0,
                    actual_file_type: file_type,
                });
            }
            return Err(WindowsIdentityError::Io(err));
        }
        validate_windows_handle_attributes(
            WindowsObjectKind::Directory,
            info.dw_file_attributes,
            file_type,
        )?;
        let mut id_info: FileIdInfo = unsafe { std::mem::zeroed() };
        let ex_ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FILE_ID_INFO_CLASS,
                (&raw mut id_info).cast::<c_void>(),
                std::mem::size_of::<FileIdInfo>() as u32,
            )
        };
        let identity = if ex_ok != 0 {
            WindowsFileIdentity::from_file_id_128(id_info.volume_serial_number, id_info.file_id)
                .ok_or(WindowsIdentityError::UnstableIdentity)?
        } else {
            let err = io::Error::last_os_error();
            let raw_code = err.raw_os_error().unwrap_or(0);
            if !is_file_id_info_fallback_error(raw_code) {
                return Err(WindowsIdentityError::Io(err));
            }
            WindowsFileIdentity::from_file_index_64(
                info.dw_volume_serial_number,
                info.n_file_index_high,
                info.n_file_index_low,
            )
            .ok_or(WindowsIdentityError::UnstableIdentity)?
        };
        let file_size = (u64::from(info.n_file_size_high) << 32) | u64::from(info.n_file_size_low);
        Ok(WindowsInspectedObject {
            kind: WindowsObjectKind::Directory,
            identity,
            file_size,
        })
    }

    unsafe fn sid_ptr_to_string(sid: *const c_void) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut wide_ptr: *mut u16 = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &raw mut wide_ptr) } == 0 || wide_ptr.is_null() {
            return None;
        }
        let _guard = LocalAllocBuf(wide_ptr.cast::<c_void>());
        let mut len = 0usize;
        while unsafe { *wide_ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(wide_ptr, len) };
        String::from_utf16(slice).ok()
    }

    /// Query the Windows string SID (`S-1-5-21-...`) of an open process handle.
    fn query_handle_user_sid(proc_handle: *mut c_void) -> Result<String, io::Error> {
        let mut raw_token: *mut c_void = ptr::null_mut();
        if unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &raw mut raw_token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw(raw_token)
            .ok_or_else(|| io::Error::other("null process token handle"))?;

        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_INFORMATION_USER,
                ptr::null_mut(),
                0,
                &raw mut needed,
            );
        }
        let min_len = std::mem::size_of::<TokenUser>();
        if (needed as usize) < min_len {
            let err = io::Error::last_os_error();
            return Err(if err.raw_os_error().unwrap_or(0) != 0 {
                err
            } else {
                io::Error::other("GetTokenInformation(TokenUser) returned undersized buffer length")
            });
        }
        const _: () = assert!(std::mem::align_of::<usize>() >= std::mem::align_of::<TokenUser>());
        let word_count = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buf: Vec<usize> = vec![0usize; word_count];
        let buf_bytes = u32::try_from(buf.len().saturating_mul(std::mem::size_of::<usize>()))
            .map_err(|_| io::Error::other("TokenUser buffer length overflow"))?;
        let mut returned: u32 = 0;
        if unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_INFORMATION_USER,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes,
                &raw mut returned,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if (returned as usize) < min_len {
            return Err(io::Error::other(
                "GetTokenInformation(TokenUser) wrote fewer bytes than TokenUser",
            ));
        }
        // SAFETY: `buf` is `usize`-aligned (>= align_of::<TokenUser>()) and `returned >= size_of::<TokenUser>()`.
        let tu = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
        if tu.sid.is_null() {
            return Err(io::Error::other("TokenUser returned null SID pointer"));
        }
        unsafe { sid_ptr_to_string(tu.sid) }
            .ok_or_else(|| io::Error::other("ConvertSidToStringSidW failed"))
    }

    /// Return the cached canonical Windows SID of the current process user.
    pub fn current_user_sid() -> Result<String, PatmatError> {
        static CACHED_SID: OnceLock<Result<String, String>> = OnceLock::new();
        let res = CACHED_SID.get_or_init(|| {
            query_handle_user_sid(unsafe { GetCurrentProcess() }).map_err(|e| e.to_string())
        });
        res.clone().map_err(|msg| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("cannot resolve current Windows user SID: {msg}"),
            )
            .with_stage("auth")
        })
    }

    /// Return a deterministic non-zero `u32` derived from the current Windows user SID.
    pub fn effective_uid() -> u32 {
        current_user_sid()
            .map(|sid| stable_uid_from_sid(&sid))
            .unwrap_or(1)
    }

    /// Query the Windows user SID of another process by PID (fails closed if inaccessible).
    pub fn query_process_user_sid(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        let proc_h = OwnedHandle::from_raw(unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        })?;
        query_handle_user_sid(proc_h.0).ok()
    }

    /// Strictly read-only per-logon-session identifier (`TokenStatistics.AuthenticationId` LUID).
    /// Constant within the same Windows login session and changes across re-login.
    pub fn current_logon_session_id() -> Option<String> {
        let mut raw_token: *mut c_void = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) } == 0 {
            return None;
        }
        let token = OwnedHandle::from_raw(raw_token)?;
        let mut stats: TokenStatistics = unsafe { std::mem::zeroed() };
        let mut ret_len: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_INFORMATION_STATISTICS,
                (&raw mut stats).cast::<c_void>(),
                std::mem::size_of::<TokenStatistics>() as u32,
                &raw mut ret_len,
            )
        };
        if ok == 0 {
            return None;
        }
        Some(format!(
            "winlogon:{:08x}:{:08x}",
            stats.authentication_id.high_part as u32, stats.authentication_id.low_part
        ))
    }

    /// Allocate a self-relative Windows `SECURITY_DESCRIPTOR` with an explicit `TokenUser` Owner
    /// SID and a protected owner-only DACL (`O:{sid}D:P(A;;GA;;;{sid})(A;;GA;;;SY)`).
    pub(crate) fn allocate_owner_only_sd() -> Result<LocalAllocBuf, PatmatError> {
        let sid = current_user_sid()?;
        let sddl = build_owner_and_dacl_sddl(&sid)
            .map_err(|msg| PatmatError::new(ErrorCode::AuthDenied, msg).with_stage("security"))?;
        let wide = to_wide_null(&sddl);
        let mut sd: *mut c_void = ptr::null_mut();
        let mut sd_size: u32 = 0;
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                &raw mut sd_size,
            )
        };
        if ok == 0 || sd.is_null() {
            let err = io::Error::last_os_error();
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {err}"),
            )
            .with_stage("security"));
        }
        Ok(LocalAllocBuf(sd))
    }

    fn extract_owner_and_dacl_from_sd(
        sd: *mut c_void,
        path: &Path,
        stage: &'static str,
    ) -> Result<(*mut c_void, *mut c_void), PatmatError> {
        let mut owner_sid: *mut c_void = ptr::null_mut();
        let mut owner_defaulted: i32 = 0;
        if unsafe { GetSecurityDescriptorOwner(sd, &raw mut owner_sid, &raw mut owner_defaulted) }
            == 0
            || owner_sid.is_null()
        {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to extract owner SID for {}", path.display()),
            )
            .with_stage(stage));
        }
        let mut dacl_present: i32 = 0;
        let mut dacl: *mut c_void = ptr::null_mut();
        let mut dacl_defaulted: i32 = 0;
        if unsafe {
            GetSecurityDescriptorDacl(
                sd,
                &raw mut dacl_present,
                &raw mut dacl,
                &raw mut dacl_defaulted,
            )
        } == 0
            || dacl_present == 0
            || dacl.is_null()
        {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to extract owner-only DACL for {}", path.display()),
            )
            .with_stage(stage));
        }
        Ok((owner_sid, dacl))
    }

    /// Apply explicit `TokenUser` ownership and a protected owner-only DACL
    /// (`O:{user_sid}D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)`) to a file or dir.
    pub fn apply_owner_only_dacl(path: &Path) -> Result<(), PatmatError> {
        let sd = allocate_owner_only_sd()?;
        let (owner_sid, dacl) = extract_owner_and_dacl_from_sd(sd.0, path, "security")?;
        let wide_path = path_to_wide_null(path);
        let rc = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                owner_sid,
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!(
                    "SetNamedSecurityInfoW failed on {} (win32 error {rc})",
                    path.display()
                ),
            )
            .with_stage("security"));
        }
        Ok(())
    }

    fn apply_owner_only_dacl_to_handle(
        handle: *mut c_void,
        path: &Path,
        stage: &'static str,
    ) -> Result<(), PatmatError> {
        let sd = allocate_owner_only_sd().map_err(|e| e.with_stage(stage))?;
        let (owner_sid, dacl) = extract_owner_and_dacl_from_sd(sd.0, path, stage)?;
        let rc = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                owner_sid,
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!(
                    "SetSecurityInfo failed on {} (win32 error {rc})",
                    path.display()
                ),
            )
            .with_stage(stage));
        }
        Ok(())
    }

    /// Return `true` if `path` is a Windows symlink, junction, or mount point reparse point.
    pub fn is_reparse_point(path: &Path) -> io::Result<bool> {
        let meta = fs::symlink_metadata(path)?;
        Ok(meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    }

    unsafe fn audit_security_descriptor_ptrs(
        owner_sid_ptr: *mut c_void,
        dacl_ptr: *mut c_void,
        sd_ptr: *mut c_void,
        path: &Path,
        stage: &'static str,
    ) -> Result<(), PatmatError> {
        let expected_sid = current_user_sid()?;
        let owner_sid = unsafe { sid_ptr_to_string(owner_sid_ptr) }.ok_or_else(|| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("cannot decode owner SID of {}", path.display()),
            )
            .with_stage(stage)
        })?;

        let mut control: u16 = 0;
        let mut rev: u32 = 0;
        let protected =
            unsafe { GetSecurityDescriptorControl(sd_ptr, &raw mut control, &raw mut rev) } != 0
                && (control & SE_DACL_PROTECTED) != 0;

        let mut aces = Vec::new();
        if !dacl_ptr.is_null() {
            let mut size_info = AclSizeInformation {
                ace_count: 0,
                acl_bytes_in_use: 0,
                acl_bytes_free: 0,
            };
            if unsafe {
                GetAclInformation(
                    dacl_ptr,
                    (&raw mut size_info).cast::<c_void>(),
                    std::mem::size_of::<AclSizeInformation>() as u32,
                    ACL_SIZE_INFORMATION_CLASS,
                )
            } == 0
            {
                let err = io::Error::last_os_error();
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "GetAclInformation failed on {} (fail-closed): {err}",
                        path.display()
                    ),
                )
                .with_stage(stage));
            }
            for idx in 0..size_info.ace_count {
                let mut ace_ptr: *mut c_void = ptr::null_mut();
                if unsafe { GetAce(dacl_ptr, idx, &raw mut ace_ptr) } == 0 || ace_ptr.is_null() {
                    let err = io::Error::last_os_error();
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "GetAce failed at index {idx} on {} (fail-closed): {err}",
                            path.display()
                        ),
                    )
                    .with_stage(stage));
                }
                let hdr = unsafe { &*(ace_ptr.cast::<AceHeader>()) };
                let (ace_type, mask, sid_str) = match hdr.ace_type {
                    ACCESS_ALLOWED_ACE_TYPE => {
                        let ace = unsafe { &*(ace_ptr.cast::<AccessAce>()) };
                        let sid = unsafe {
                            sid_ptr_to_string((&raw const ace.sid_start).cast::<c_void>())
                        }
                        .unwrap_or_else(|| "unknown".to_string());
                        (WindowsAceType::Allow, ace.mask, sid)
                    }
                    ACCESS_DENIED_ACE_TYPE => {
                        let ace = unsafe { &*(ace_ptr.cast::<AccessAce>()) };
                        let sid = unsafe {
                            sid_ptr_to_string((&raw const ace.sid_start).cast::<c_void>())
                        }
                        .unwrap_or_else(|| "unknown".to_string());
                        (WindowsAceType::Deny, ace.mask, sid)
                    }
                    _ => (WindowsAceType::Unknown, 0, "unknown-ace".to_string()),
                };
                aces.push(WindowsDaclAce {
                    ace_type,
                    trustee_sid: sid_str,
                    access_mask: mask,
                });
            }
        }

        let audit = audit_owner_only_dacl(&owner_sid, &expected_sid, protected, &aces);
        if !audit.ok {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "unsafe Windows ACL on {}: {}",
                    path.display(),
                    audit
                        .reason
                        .unwrap_or_else(|| "DACL is not strictly owner-only".to_string())
                ),
            )
            .with_stage(stage)
            .with_next_step(format!(
                "Reset permissions on \"{}\" so only the current Windows user and SYSTEM have access.",
                path.display()
            )));
        }
        Ok(())
    }

    fn verify_owner_only_handle(
        handle: *mut c_void,
        path: &Path,
        stage: &'static str,
    ) -> Result<(), PatmatError> {
        let mut owner_sid_ptr: *mut c_void = ptr::null_mut();
        let mut dacl_ptr: *mut c_void = ptr::null_mut();
        let mut sd_ptr: *mut c_void = ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner_sid_ptr,
                ptr::null_mut(),
                &raw mut dacl_ptr,
                ptr::null_mut(),
                &raw mut sd_ptr,
            )
        };
        if rc != 0 || sd_ptr.is_null() {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "GetSecurityInfo failed on {} (win32 error {rc})",
                    path.display()
                ),
            )
            .with_stage(stage));
        }
        let _sd_guard = LocalAllocBuf(sd_ptr);
        unsafe { audit_security_descriptor_ptrs(owner_sid_ptr, dacl_ptr, sd_ptr, path, stage) }
    }

    /// Verify a Windows file or directory is NOT a reparse point and passes strict owner-only DACL
    /// audit against the current user SID.
    pub fn verify_owner_only_path(path: &Path, stage: &'static str) -> Result<(), PatmatError> {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            PatmatError::new(
                if e.kind() == io::ErrorKind::NotFound {
                    ErrorCode::DaemonUnavailable
                } else {
                    ErrorCode::AuthDenied
                },
                format!("cannot inspect {}: {e}", path.display()),
            )
            .with_stage(stage)
        })?;
        if meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("refusing symlink/reparse point {}", path.display()),
            )
            .with_stage(stage));
        }

        let wide_path = path_to_wide_null(path);
        let mut owner_sid_ptr: *mut c_void = ptr::null_mut();
        let mut dacl_ptr: *mut c_void = ptr::null_mut();
        let mut sd_ptr: *mut c_void = ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner_sid_ptr,
                ptr::null_mut(),
                &raw mut dacl_ptr,
                ptr::null_mut(),
                &raw mut sd_ptr,
            )
        };
        if rc != 0 || sd_ptr.is_null() {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "GetNamedSecurityInfoW failed on {} (win32 error {rc})",
                    path.display()
                ),
            )
            .with_stage(stage));
        }
        let _sd_guard = LocalAllocBuf(sd_ptr);
        unsafe { audit_security_descriptor_ptrs(owner_sid_ptr, dacl_ptr, sd_ptr, path, stage) }
    }

    /// Atomically create a new private directory (`CreateDirectoryW`) with a protected owner-only
    /// `SECURITY_ATTRIBUTES` descriptor (`D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)`).
    /// Returns `io::ErrorKind::AlreadyExists` if the path already exists.
    pub fn create_private_dir_new_windows(path: &Path) -> io::Result<()> {
        let sd = allocate_owner_only_sd()
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.message))?;
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd.0,
            b_inherit_handle: 0,
        };
        let wide = path_to_wide_null_checked(path)?;
        if unsafe { CreateDirectoryW(wide.as_ptr(), &raw const sa) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Atomically create a new empty private regular file (`CreateFileW` with `CREATE_NEW`,
    /// `FILE_FLAG_OPEN_REPARSE_POINT`, and a protected owner-only `SECURITY_ATTRIBUTES`).
    /// Returns `io::ErrorKind::AlreadyExists` if the path already exists.
    pub fn create_private_file_new_windows(path: &Path) -> io::Result<File> {
        let sd = allocate_owner_only_sd()
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.message))?;
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd.0,
            b_inherit_handle: 0,
        };
        let wide = path_to_wide_null_checked(path)?;
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                &raw const sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created valid file handle owned solely by this caller.
        Ok(unsafe { File::from_raw_handle(raw) })
    }

    struct WindowsNativeOps;

    impl PrivateObjectOps for WindowsNativeOps {
        type FileHandle = File;

        fn inspect_dir(
            &mut self,
            path: &Path,
        ) -> Result<WindowsInspectedObject, WindowsIdentityError> {
            inspect_dir_identity(path)
        }

        fn verify_dir_owner_only_bound(
            &mut self,
            path: &Path,
            expected_identity: WindowsFileIdentity,
            stage: &'static str,
        ) -> Result<(), PatmatError> {
            let handle = open_dir_handle_no_reparse(path, FILE_READ_ATTRIBUTES | READ_CONTROL)
                .map_err(|err| {
                    PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "cannot open directory {} for ACL verification: {err}",
                            path.display()
                        ),
                    )
                    .with_stage(stage)
                })?;
            let inspected = inspect_dir_handle_raw(handle.0).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "directory {} failed handle inspection: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })?;
            verify_identity_matches(expected_identity, inspected.identity).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "directory {} changed identity during ACL verification: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })?;
            verify_owner_only_handle(handle.0, path, stage)?;
            drop(handle);
            verify_dir_identity(path, expected_identity).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "directory {} changed identity after ACL verification: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })
        }

        fn create_dir_new(&mut self, path: &Path) -> io::Result<()> {
            create_private_dir_new_windows(path)
        }

        fn protect_and_verify_new_dir(
            &mut self,
            path: &Path,
            expected_identity: WindowsFileIdentity,
            stage: &'static str,
        ) -> Result<(), PatmatError> {
            let handle = open_dir_handle_no_reparse(
                path,
                FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | WRITE_OWNER,
            )
            .map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "cannot open newly created directory {} for DACL protection: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })?;
            let inspected = inspect_dir_handle_raw(handle.0).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "newly created directory {} failed handle inspection: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })?;
            verify_identity_matches(expected_identity, inspected.identity).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "newly created directory {} changed identity before DACL protection: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })?;
            apply_owner_only_dacl_to_handle(handle.0, path, stage)?;
            verify_owner_only_handle(handle.0, path, stage)?;
            drop(handle);
            verify_dir_identity(path, expected_identity).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "newly created directory {} changed identity during DACL protection: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })
        }

        fn remove_empty_dir_if_identity_matches(
            &mut self,
            path: &Path,
            expected: WindowsFileIdentity,
        ) -> Result<bool, WindowsIdentityError> {
            remove_empty_dir_if_identity_matches(path, expected)
        }

        fn create_file_new_exclusive(
            &mut self,
            path: &Path,
            stage: &'static str,
        ) -> Result<(File, WindowsInspectedObject), PatmatError> {
            let file = create_private_file_new_windows(path).map_err(|io| {
                let code = if io.raw_os_error().is_none() {
                    ErrorCode::AuthDenied
                } else {
                    ErrorCode::DaemonUnavailable
                };
                PatmatError::new(
                    code,
                    format!("failed to create private file {}: {io}", path.display()),
                )
                .with_stage(stage)
            })?;
            let inspected = inspect_file_handle_identity(&file).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "cannot inspect newly created private file {}: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })?;
            Ok((file, inspected))
        }

        fn protect_and_verify_new_file(
            &mut self,
            file: &File,
            path: &Path,
            expected_identity: WindowsFileIdentity,
            stage: &'static str,
        ) -> Result<(), PatmatError> {
            let inspected = inspect_file_handle_identity(file).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "newly created private file {} failed handle inspection: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })?;
            verify_identity_matches(expected_identity, inspected.identity).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "newly created private file {} handle identity mismatch: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })?;
            let raw = file.as_raw_handle().cast::<c_void>();
            apply_owner_only_dacl_to_handle(raw, path, stage)?;
            verify_owner_only_handle(raw, path, stage)?;
            verify_regular_file_identity(path, expected_identity).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "newly created private file {} changed identity during DACL protection: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })
        }

        fn write_all_to_file(
            &mut self,
            file: &mut File,
            bytes: &[u8],
            sync: bool,
        ) -> io::Result<()> {
            file.write_all(bytes)?;
            if sync {
                file.sync_all()?;
            }
            Ok(())
        }

        fn remove_regular_file_if_identity_matches(
            &mut self,
            path: &Path,
            expected: WindowsFileIdentity,
        ) -> Result<bool, WindowsIdentityError> {
            remove_regular_file_if_identity_matches(path, Some(expected))
        }

        fn open_existing_file_no_reparse(
            &mut self,
            path: &Path,
        ) -> Result<(File, WindowsInspectedObject), WindowsIdentityError> {
            open_regular_file_no_reparse(path)
        }

        fn verify_open_file_owner_only_bound(
            &mut self,
            file: &File,
            path: &Path,
            expected_identity: WindowsFileIdentity,
            stage: &'static str,
        ) -> Result<(), PatmatError> {
            let inspected = inspect_file_handle_identity(file).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "private file {} failed handle inspection: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })?;
            verify_identity_matches(expected_identity, inspected.identity).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "private file {} handle identity mismatch: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })?;
            verify_owner_only_handle(file.as_raw_handle().cast::<c_void>(), path, stage)?;
            verify_regular_file_identity(path, expected_identity).map_err(|err| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "private file {} changed identity during handle verification: {err}",
                        path.display()
                    ),
                )
                .with_stage(stage)
            })
        }

        fn read_file_bounded(&mut self, file: &mut File, max_bytes: u64) -> io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            std::io::Read::by_ref(file)
                .take(max_bytes.saturating_add(1))
                .read_to_end(&mut buf)?;
            Ok(buf)
        }
    }

    /// Ensure a private Windows directory tree exists with classified `OsIo` vs `Integrity`
    /// errors (FIX-21):
    /// - Verifies existing ancestors and leaf have no reparse points (`..` and roots rejected).
    /// - Creates every missing parent and leaf component top-down with protected owner-only DACL
    ///   (never plain `create_dir_all`), verifying handle-bound type/DACL/identity on each step.
    /// - Re-verifies full type/DACL/identity on `AlreadyExists`.
    /// - On any failure, rolls back ONLY newly-created directories in reverse order strictly when
    ///   their kernel identity still matches.
    pub fn ensure_private_dir_classified_windows(
        path: &Path,
        stage: &'static str,
    ) -> Result<WindowsInspectedObject, WindowsPrivateDirError> {
        let mut ops = WindowsNativeOps;
        ensure_private_dir_with_ops(&mut ops, path, stage).map(|(inspected, _)| inspected)
    }

    /// Ensure a private Windows directory tree exists with strict ancestor/leaf verification,
    /// per-component owner-only DACL creation (never plain `create_dir_all`), and identity-matched
    /// rollback on failure, returning BOTH the verified leaf object AND the exact top-down stack
    /// of directories newly created by this call (excluding pre-existing directories and
    /// concurrently `AlreadyExists`-created directories).
    pub fn ensure_private_dir_tree_with_created_windows(
        path: &Path,
        stage: &'static str,
    ) -> Result<(WindowsInspectedObject, Vec<(PathBuf, WindowsFileIdentity)>), PatmatError> {
        let mut ops = WindowsNativeOps;
        ensure_private_dir_with_ops(&mut ops, path, stage)
            .map_err(WindowsPrivateDirError::into_patmat_error)
    }

    /// Ensure a private Windows directory tree exists with strict ancestor/leaf verification,
    /// per-component owner-only DACL creation (never plain `create_dir_all`), and identity-matched
    /// rollback on failure (FIX-21).
    pub fn ensure_private_dir_tree_windows(
        path: &Path,
        stage: &'static str,
    ) -> Result<WindowsInspectedObject, PatmatError> {
        ensure_private_dir_tree_with_created_windows(path, stage).map(|(inspected, _)| inspected)
    }

    /// Atomically create a brand-new empty private Windows regular file (`CREATE_NEW`,
    /// `FILE_FLAG_OPEN_REPARSE_POINT`, owner-only `SECURITY_ATTRIBUTES`), verifying ancestors,
    /// handle identity, handle-bound owner-only DACL (`SetSecurityInfo`/`GetSecurityInfo`), and
    /// path identity BEFORE returning so zero bytes can be written prior to verified protection.
    /// On any failure, closes the handle and rolls back ONLY if on-disk identity matches (FIX-21).
    pub fn create_private_file_exclusive_windows(
        path: &Path,
        stage: &'static str,
    ) -> Result<WindowsVerifiedFile, PatmatError> {
        let mut ops = WindowsNativeOps;
        let (file, inspected) = create_private_file_exclusive_with_ops(&mut ops, path, stage)?;
        Ok(WindowsVerifiedFile { file, inspected })
    }

    /// Exclusively create, protect/verify (zero bytes before verified owner-only DACL + identity),
    /// write `bytes`, and optionally `sync_all()` a private Windows regular file, rolling back
    /// ONLY if the newly-created file's kernel identity still matches on any error (FIX-21).
    pub fn write_private_file_exclusive_windows(
        path: &Path,
        bytes: &[u8],
        sync: bool,
        stage: &'static str,
    ) -> Result<WindowsInspectedObject, PatmatError> {
        let mut ops = WindowsNativeOps;
        write_private_file_exclusive_with_ops(&mut ops, path, bytes, sync, stage)
    }

    /// Strictly read-only handle-bound open of an existing private Windows regular file (FIX-21).
    ///
    /// - Returns `Ok(None)` when the file (or an uncreated parent under clean non-reparse
    ///   ancestors) does not exist.
    /// - Rejects `..`, reparse ancestors/leaf, non-regular/non-disk objects, broad/unprotected
    ///   DACLs, foreign owners (verified directly on the opened handle via `GetSecurityInfo`),
    ///   and identity swaps.
    pub fn open_existing_private_file_windows(
        path: &Path,
        stage: &'static str,
    ) -> Result<Option<WindowsVerifiedFile>, PatmatError> {
        let mut ops = WindowsNativeOps;
        let Some((file, inspected)) = open_existing_private_file_with_ops(&mut ops, path, stage)?
        else {
            return Ok(None);
        };
        Ok(Some(WindowsVerifiedFile { file, inspected }))
    }

    /// Strictly read-only handle-bound open and bounded read (`<= max_bytes`) of an existing
    /// private Windows regular file (FIX-21).
    pub fn read_existing_private_file_bounded_windows(
        path: &Path,
        max_bytes: u64,
        stage: &'static str,
    ) -> Result<Option<(Vec<u8>, WindowsInspectedObject)>, PatmatError> {
        let mut ops = WindowsNativeOps;
        read_existing_private_file_bounded_with_ops(&mut ops, path, max_bytes, stage)
    }

    /// Verify an already-open Windows regular `File` handle is non-reparse, regular disk file,
    /// matches `path` identity, and passes strict owner-only DACL audit directly on the handle
    /// via `GetSecurityInfo` (FIX-21).
    pub fn verify_owner_only_file_handle_windows(
        file: &File,
        path: &Path,
        stage: &'static str,
    ) -> Result<WindowsInspectedObject, PatmatError> {
        let inspected = inspect_file_handle_identity(file).map_err(|err| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "private file {} failed handle inspection: {err}",
                    path.display()
                ),
            )
            .with_stage(stage)
        })?;
        verify_owner_only_handle(file.as_raw_handle().cast::<c_void>(), path, stage)?;
        verify_regular_file_identity(path, inspected.identity).map_err(|err| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "private file {} changed identity during handle verification: {err}",
                    path.display()
                ),
            )
            .with_stage(stage)
        })?;
        Ok(inspected)
    }

    /// Ensure a private Windows directory exists, is not a reparse point, and has a protected
    /// owner-only DACL.
    pub fn ensure_private_dir_windows(path: &Path) -> Result<(), PatmatError> {
        ensure_private_dir_tree_windows(path, "daemon").map(|_| ())
    }

    /// Strictly read-only verification of an existing private Windows directory.
    pub fn verify_existing_private_dir_windows(path: &Path) -> Result<bool, PatmatError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_dir() {
                    return Err(PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("path {} is not a directory", path.display()),
                    )
                    .with_stage("daemon"));
                }
                verify_owner_only_path(path, "daemon")?;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("cannot inspect {}: {e}", path.display()),
            )
            .with_stage("daemon")),
        }
    }

    /// Strictly read-only verification of an existing private Windows regular file.
    pub fn verify_private_regular_file_windows(
        path: &Path,
        max_bytes: u64,
        stage: &'static str,
    ) -> Result<fs::Metadata, PatmatError> {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            PatmatError::new(
                if e.kind() == io::ErrorKind::NotFound {
                    ErrorCode::DaemonUnavailable
                } else {
                    ErrorCode::AuthDenied
                },
                format!("cannot inspect private file {}: {e}", path.display()),
            )
            .with_stage(stage)
        })?;
        if !meta.file_type().is_file() {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("private path {} is not a regular file", path.display()),
            )
            .with_stage(stage));
        }
        verify_owner_only_path(path, stage)?;
        if meta.len() > max_bytes {
            return Err(PatmatError::new(
                ErrorCode::MessageTooLarge,
                format!(
                    "private file {} is {} bytes, exceeding limit {max_bytes}",
                    path.display(),
                    meta.len()
                ),
            )
            .with_stage(stage));
        }
        Ok(meta)
    }

    /// Open or create a regular private file on Windows, rejecting reparse points and applying +
    /// verifying an owner-only DACL before returning when created.
    pub fn open_private_file_windows(
        path: &Path,
        read: bool,
        write: bool,
        create: bool,
        create_new: bool,
        append: bool,
    ) -> io::Result<File> {
        let existed = match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing symlink or reparse point",
                    ));
                }
                true
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        let (file, created_now) = if create_new && !read && write && !append {
            (create_private_file_new_windows(path)?, true)
        } else {
            let access_mode = match (read, write, append) {
                (true, false, false) => GENERIC_READ,
                (false, true, false) => GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                (true, true, false) => GENERIC_READ | GENERIC_WRITE,
                (false, _, true) => FILE_GENERIC_WRITE_NO_OVERWRITE | FILE_READ_ATTRIBUTES,
                (true, _, true) => GENERIC_READ | FILE_GENERIC_WRITE_NO_OVERWRITE,
                (false, false, false) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "open_private_file_windows requires read, write, or append access",
                    ));
                }
            };
            let disposition = if create_new {
                CREATE_NEW
            } else if create {
                OPEN_ALWAYS
            } else {
                OPEN_EXISTING
            };
            // Always supply an explicit owner-only security descriptor (`O:{TokenUser}D:P(...)`,
            // `bInheritHandle = FALSE`) when creating files so concurrent openers on elevated
            // Windows accounts never observe an intermediate `BUILTIN\Administrators` owner SID.
            let sd_opt =
                if create || create_new {
                    Some(allocate_owner_only_sd().map_err(|err| {
                        io::Error::new(io::ErrorKind::PermissionDenied, err.message)
                    })?)
                } else {
                    None
                };
            let sa = sd_opt.as_ref().map(|sd| SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: sd.0,
                b_inherit_handle: 0,
            });
            let sa_ptr = sa
                .as_ref()
                .map_or(ptr::null(), |s| s as *const SecurityAttributes);
            let wide = path_to_wide_null_checked(path)?;
            let raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    access_mode,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    sa_ptr,
                    disposition,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    ptr::null_mut(),
                )
            };
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let already_existed = disposition == OPEN_ALWAYS
                && io::Error::last_os_error().raw_os_error() == Some(ERROR_ALREADY_EXISTS);
            let created_now = create_new || (disposition == OPEN_ALWAYS && !already_existed);
            // SAFETY: `raw` is a newly opened valid file handle owned solely by this caller.
            (unsafe { File::from_raw_handle(raw) }, created_now)
        };
        let inspected = inspect_file_handle_identity(&file)
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
        if (!existed || created_now || create_new) && (write || append) {
            let protect_res = apply_owner_only_dacl(path)
                .and_then(|()| verify_owner_only_path(path, "security"))
                .and_then(|()| {
                    verify_regular_file_identity(path, inspected.identity).map_err(|err| {
                        PatmatError::new(
                            ErrorCode::AuthDenied,
                            format!(
                                "newly created private file {} changed identity during DACL protection: {err}",
                                path.display()
                            ),
                        )
                        .with_stage("security")
                    })
                });
            if let Err(err) = protect_res {
                drop(file);
                let _ = remove_regular_file_if_identity_matches(path, Some(inspected.identity));
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, err.message));
            }
        }
        Ok(file)
    }

    /// Atomically replace `dst` with `src` via `MoveFileExW(MOVEFILE_REPLACE_EXISTING |
    /// MOVEFILE_WRITE_THROUGH)` without ever deleting `dst` prior to replacement.
    pub fn replace_file_atomic_windows(src: &Path, dst: &Path) -> io::Result<()> {
        let src_w = path_to_wide_null(src);
        let dst_w = path_to_wide_null(dst);
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Exclusive byte-range file lock on Windows (`LockFileEx`) backing `FlockGuard`.
    pub struct WindowsFileLockGuard {
        file: File,
    }

    impl WindowsFileLockGuard {
        pub fn try_lock_exclusive(file: File) -> Result<Option<Self>, PatmatError> {
            let mut ov: Overlapped = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                LockFileEx(
                    file.as_raw_handle().cast::<c_void>(),
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    1,
                    0,
                    &raw mut ov,
                )
            };
            if rc != 0 {
                return Ok(Some(Self { file }));
            }
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(ERROR_LOCK_VIOLATION) | Some(ERROR_IO_PENDING)
            ) {
                return Ok(None);
            }
            Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("LockFileEx(non-blocking) failed: {err}"),
            )
            .with_stage("daemon"))
        }

        pub fn lock_exclusive_blocking(file: File) -> Result<Self, PatmatError> {
            let mut ov: Overlapped = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                LockFileEx(
                    file.as_raw_handle().cast::<c_void>(),
                    LOCKFILE_EXCLUSIVE_LOCK,
                    0,
                    1,
                    0,
                    &raw mut ov,
                )
            };
            if rc != 0 {
                return Ok(Self { file });
            }
            let err = io::Error::last_os_error();
            Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("LockFileEx(blocking) failed: {err}"),
            )
            .with_stage("daemon"))
        }
    }

    impl Drop for WindowsFileLockGuard {
        fn drop(&mut self) {
            let mut ov: Overlapped = unsafe { std::mem::zeroed() };
            unsafe {
                UnlockFileEx(
                    self.file.as_raw_handle().cast::<c_void>(),
                    0,
                    1,
                    0,
                    &raw mut ov,
                );
            }
        }
    }

    /// Per-user named Windows Mutex guard (`CreateMutexW` with owner-only DACL) for single-instance
    /// wake arbitration across processes.
    pub struct WindowsNamedMutexGuard {
        handle: OwnedHandle,
    }

    impl WindowsNamedMutexGuard {
        pub fn try_acquire(name: &str) -> Result<Option<Self>, PatmatError> {
            let sd = allocate_owner_only_sd()?;
            let sa = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: sd.0,
                b_inherit_handle: 0,
            };
            let wide = to_wide_null(name);
            let raw = unsafe { CreateMutexW(&raw const sa, 0, wide.as_ptr()) };
            let Some(handle) = OwnedHandle::from_raw(raw) else {
                let err = io::Error::last_os_error();
                return Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("CreateMutexW({name}) failed: {err}"),
                )
                .with_stage("daemon"));
            };
            let wait = unsafe { WaitForSingleObject(handle.0, 0) };
            if wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED {
                Ok(Some(Self { handle }))
            } else {
                Ok(None)
            }
        }
    }

    impl Drop for WindowsNamedMutexGuard {
        fn drop(&mut self) {
            unsafe {
                ReleaseMutex(self.handle.0);
            }
        }
    }

    /// Check whether a Windows process ID is currently alive (`GetExitCodeProcess == STILL_ACTIVE`).
    pub fn is_pid_alive_windows(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        let Some(h) = OwnedHandle::from_raw(unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        }) else {
            return false;
        };
        let mut exit_code: u32 = 0;
        if unsafe { GetExitCodeProcess(h.0, &raw mut exit_code) } == 0 {
            return false;
        }
        exit_code == STILL_ACTIVE
    }

    /// Query Windows process creation time (raw 100-ns FILETIME ticks) and direct parent PID.
    pub fn query_process_creation_and_ppid(pid: u32) -> Option<(u64, u32)> {
        if pid == 0 {
            return None;
        }
        let proc_h = OwnedHandle::from_raw(unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        })?;
        let mut create_ft = FileTime {
            dw_low_date_time: 0,
            dw_high_date_time: 0,
        };
        let mut exit_ft = create_ft;
        let mut kernel_ft = create_ft;
        let mut user_ft = create_ft;
        if unsafe {
            GetProcessTimes(
                proc_h.0,
                &raw mut create_ft,
                &raw mut exit_ft,
                &raw mut kernel_ft,
                &raw mut user_ft,
            )
        } == 0
        {
            return None;
        }

        let snap =
            OwnedHandle::from_raw(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })?;
        let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        if unsafe { Process32FirstW(snap.0, &raw mut entry) } == 0 {
            return None;
        }
        loop {
            if entry.th32_process_id == pid {
                return Some((create_ft.as_u64(), entry.th32_parent_process_id));
            }
            if unsafe { Process32NextW(snap.0, &raw mut entry) } == 0 {
                break;
            }
        }
        None
    }

    /// Query the full Win32 executable path of `pid` via `QueryFullProcessImageNameW`.
    pub fn query_process_executable_path(pid: u32) -> Option<PathBuf> {
        if pid == 0 {
            return None;
        }
        let proc_h = OwnedHandle::from_raw(unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        })?;
        let mut buf = vec![0u16; 4096];
        let mut len = buf.len() as u32;
        if unsafe { QueryFullProcessImageNameW(proc_h.0, 0, buf.as_mut_ptr(), &raw mut len) } == 0
            || len == 0
        {
            return None;
        }
        let s = String::from_utf16(&buf[..len as usize]).ok()?;
        let p = PathBuf::from(&s);
        Some(fs::canonicalize(&p).unwrap_or(p))
    }

    /// Query the Windows Terminal Services session ID for `pid` (`0` = non-interactive services).
    pub fn query_process_session_id(pid: u32) -> Option<u32> {
        if pid == 0 {
            return None;
        }
        let mut sid: u32 = 0;
        if unsafe { ProcessIdToSessionId(pid, &raw mut sid) } == 0 {
            return None;
        }
        Some(sid)
    }

    /// Query the kernel command line of `pid` via `NtQueryInformationProcess(ProcessCommandLineInformation)`.
    /// Uses `PROCESS_QUERY_LIMITED_INFORMATION` with aligned, bounds-checked buffers.
    pub fn query_process_command_line(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        let proc_h = OwnedHandle::from_raw(unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        })?;
        const _: () =
            assert!(std::mem::align_of::<usize>() >= std::mem::align_of::<UnicodeString>());

        let mut needed: u32 = 0;
        let st = unsafe {
            NtQueryInformationProcess(
                proc_h.0,
                PROCESS_COMMAND_LINE_INFORMATION,
                ptr::null_mut(),
                0,
                &raw mut needed,
            )
        };
        if st != STATUS_INFO_LENGTH_MISMATCH
            && st != STATUS_BUFFER_TOO_SMALL
            && st != STATUS_BUFFER_OVERFLOW
        {
            return None;
        }
        let min_len = std::mem::size_of::<UnicodeString>();
        let cap_bytes = needed as usize;
        if cap_bytes < min_len || cap_bytes > 64 * 1024 {
            return None;
        }
        let word_count = cap_bytes.div_ceil(std::mem::size_of::<usize>());
        let mut buf: Vec<usize> = vec![0usize; word_count];
        let buf_bytes =
            u32::try_from(buf.len().saturating_mul(std::mem::size_of::<usize>())).ok()?;
        let mut returned: u32 = 0;
        let st2 = unsafe {
            NtQueryInformationProcess(
                proc_h.0,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes,
                &raw mut returned,
            )
        };
        if st2 < 0 || (returned as usize) < min_len {
            return None;
        }
        // SAFETY: `buf` is `usize`-aligned (>= align_of::<UnicodeString>()) and `returned >= min_len`.
        let us = unsafe { &*(buf.as_ptr().cast::<UnicodeString>()) };
        if us.length == 0 {
            return Some(String::new());
        }
        #[allow(clippy::manual_is_multiple_of)]
        if us.buffer.is_null() || us.length % 2 != 0 {
            return None;
        }
        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start.checked_add(buf_bytes as usize)?;
        let str_start = us.buffer as usize;
        let str_end = str_start.checked_add(us.length as usize)?;
        #[allow(clippy::manual_is_multiple_of)]
        if str_start < buf_start
            || str_end > buf_end
            || str_start % std::mem::align_of::<u16>() != 0
        {
            return None;
        }
        let code_units = (us.length as usize) / 2;
        let slice = unsafe { std::slice::from_raw_parts(us.buffer as *const u16, code_units) };
        String::from_utf16(slice).ok()
    }

    /// Temporarily clear `HANDLE_FLAG_INHERIT` on this process's standard input/output/error
    /// handles while executing `f` (e.g. spawning a detached background daemon).
    ///
    /// On Windows, `std::process::Command::spawn` calls `CreateProcessW(..., bInheritHandles = TRUE)`
    /// without `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`; if our own stdout/stderr are inheritable pipes
    /// created by a caller capturing our output (`Command::output()`, PowerShell `$out = & ...`),
    /// a long-lived detached child would otherwise inherit those pipe write-ends and hang the caller
    /// forever waiting for EOF even when the child redirects its own stdio to `NUL`/log files.
    pub fn with_non_inheritable_stdio_handles_windows<R>(f: impl FnOnce() -> R) -> R {
        static STDIO_INHERIT_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
        let _lock = STDIO_INHERIT_LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        struct RestoreGuard(Vec<*mut c_void>);
        impl Drop for RestoreGuard {
            fn drop(&mut self) {
                for &h in &self.0 {
                    unsafe {
                        let _ = SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
                    }
                }
            }
        }

        let mut cleared = Vec::with_capacity(3);
        for std_id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let h = unsafe { GetStdHandle(std_id) };
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                continue;
            }
            let mut flags: u32 = 0;
            if unsafe { GetHandleInformation(h, &raw mut flags) } != 0
                && (flags & HANDLE_FLAG_INHERIT) != 0
                && unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) } != 0
            {
                cleared.push(h);
            }
        }
        let _restore = RestoreGuard(cleared);
        f()
    }

    /// Return `true` iff standard input is attached to an interactive Windows console.
    pub fn stdin_is_console_tty() -> bool {
        let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return false;
        }
        if unsafe { GetFileType(h) } != FILE_TYPE_CHAR {
            return false;
        }
        let mut mode: u32 = 0;
        unsafe { GetConsoleMode(h, &raw mut mode) != 0 }
    }

    static CTRL_HANDLER_TARGET: OnceLock<&'static AtomicBool> = OnceLock::new();

    unsafe extern "system" fn ctrl_handler(_ctrl_type: u32) -> i32 {
        if let Some(flag) = CTRL_HANDLER_TARGET.get() {
            flag.store(true, Ordering::SeqCst);
            return 1;
        }
        0
    }

    /// Install a Windows console Ctrl-C / Ctrl-Break / Close handler setting `flag = true`.
    pub fn install_ctrl_c_handler(flag: &'static AtomicBool) {
        let _ = CTRL_HANDLER_TARGET.set(flag);
        unsafe {
            SetConsoleCtrlHandler(Some(ctrl_handler), 1);
        }
    }
}

#[cfg(windows)]
pub use native::{
    WindowsFileLockGuard, WindowsNamedMutexGuard, apply_owner_only_dacl,
    create_private_dir_new_windows, create_private_file_exclusive_windows,
    create_private_file_new_windows, current_logon_session_id, current_user_sid, effective_uid,
    ensure_private_dir_classified_windows, ensure_private_dir_tree_windows,
    ensure_private_dir_tree_with_created_windows, ensure_private_dir_windows,
    install_ctrl_c_handler, is_pid_alive_windows, is_reparse_point,
    open_existing_private_file_windows, open_private_file_windows, query_process_command_line,
    query_process_creation_and_ppid, query_process_executable_path, query_process_session_id,
    query_process_user_sid, read_existing_private_file_bounded_windows,
    replace_file_atomic_windows, stdin_is_console_tty, verify_existing_private_dir_windows,
    verify_owner_only_file_handle_windows, verify_owner_only_path,
    verify_private_regular_file_windows, with_non_inheritable_stdio_handles_windows,
    write_private_file_exclusive_windows,
};

#[cfg(windows)]
pub(crate) use native::{OwnedHandle, SecurityAttributes, allocate_owner_only_sd, to_wide_null};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_only_sddl_and_dacl_audit_reject_broad_and_foreign_principals() {
        let owner = "S-1-5-21-3623811015-3361044348-30300820-1001";
        let sddl = build_owner_only_sddl(owner).unwrap();
        assert_eq!(sddl, format!("D:P(A;;GA;;;{owner})(A;;GA;;;SY)"));
        let full_sddl = build_owner_and_dacl_sddl(owner).unwrap();
        assert_eq!(
            full_sddl,
            format!("O:{owner}D:P(A;;GA;;;{owner})(A;;GA;;;SY)")
        );

        // Injection / invalid SID rejected
        assert!(build_owner_only_sddl("S-1-5-21-1)(A;;GA;;;WD").is_err());
        assert!(build_owner_only_sddl("S-1-1-0").is_err());
        assert!(build_owner_and_dacl_sddl("S-1-5-21-1)(A;;GA;;;WD").is_err());
        assert!(build_owner_and_dacl_sddl("S-1-1-0").is_err());

        // Strict owner + SYSTEM protected DACL passes
        let ok = audit_owner_only_dacl(
            owner,
            owner,
            true,
            &[
                WindowsDaclAce {
                    ace_type: WindowsAceType::Allow,
                    trustee_sid: owner.into(),
                    access_mask: 0x1000_0000,
                },
                WindowsDaclAce {
                    ace_type: WindowsAceType::Allow,
                    trustee_sid: WINDOWS_SYSTEM_SID.into(),
                    access_mask: 0x1000_0000,
                },
            ],
        );
        assert!(ok.ok);

        // Unprotected DACL rejected
        let unprotected = audit_owner_only_dacl(
            owner,
            owner,
            false,
            &[WindowsDaclAce {
                ace_type: WindowsAceType::Allow,
                trustee_sid: owner.into(),
                access_mask: 0x1000_0000,
            }],
        );
        assert!(!unprotected.ok);

        // Everyone / Users / foreign user Allow ACEs rejected
        for bad_sid in ["S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-21-999-1002"] {
            let bad = audit_owner_only_dacl(
                owner,
                owner,
                true,
                &[
                    WindowsDaclAce {
                        ace_type: WindowsAceType::Allow,
                        trustee_sid: owner.into(),
                        access_mask: 0x1000_0000,
                    },
                    WindowsDaclAce {
                        ace_type: WindowsAceType::Allow,
                        trustee_sid: bad_sid.into(),
                        access_mask: 0x8000_0000,
                    },
                ],
            );
            assert!(!bad.ok, "expected rejection for trustee {bad_sid}");
            assert!(bad.rejected_trustees.contains(&bad_sid.to_string()));
        }
    }

    #[test]
    fn pipe_and_mutex_names_are_deterministic_and_user_isolated() {
        let p1 = derive_windows_pipe_name(
            Path::new(r"C:\Users\Alice\AppData\Local\patmat\run\patmatd.sock"),
            "S-1-5-21-1-1001",
        );
        let p2 = derive_windows_pipe_name(
            Path::new("c:/users/alice/appdata/local/patmat/run/patmatd.sock"),
            "S-1-5-21-1-1001",
        );
        let p_other_user = derive_windows_pipe_name(
            Path::new(r"C:\Users\Alice\AppData\Local\patmat\run\patmatd.sock"),
            "S-1-5-21-1-1002",
        );
        assert_eq!(p1, p2);
        assert_ne!(p1, p_other_user);
        assert!(p1.starts_with(r"\\.\pipe\patmat-"));

        let m1 = derive_windows_mutex_name(
            Path::new(r"C:\Users\Alice\AppData\Local\patmat\state\daemon.lock"),
            "S-1-5-21-1-1001",
        );
        assert!(m1.starts_with(r"Local\patmat-lock-"));
    }

    #[test]
    fn filetime_conversion_and_user_dirs_match_windows_conventions() {
        // 1970-01-01T00:00:01.250000Z
        assert_eq!(
            filetime_100ns_to_unix_us(WINDOWS_TO_UNIX_EPOCH_100NS + 12_500_000),
            1_250_000
        );
        let dirs = windows_user_dirs_from_env(
            Some(r"C:\Users\Tester"),
            Some(r"C:\Users\Tester\AppData\Roaming"),
            Some(r"C:\Users\Tester\AppData\Local"),
        )
        .unwrap();
        assert_eq!(
            dirs.config_dir,
            PathBuf::from(r"C:\Users\Tester\AppData\Roaming").join("patmat")
        );
        assert_eq!(
            dirs.state_dir,
            PathBuf::from(r"C:\Users\Tester\AppData\Local")
                .join("patmat")
                .join("state")
        );
    }

    mod private_object_ops_tests {
        use super::*;
        use std::collections::BTreeMap;

        const TEST_OWNER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";
        const FOREIGN_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1002";

        #[derive(Clone, Debug)]
        struct MockAcl {
            owner_sid: String,
            protected_dacl: bool,
            aces: Vec<WindowsDaclAce>,
        }

        impl MockAcl {
            fn owner_only() -> Self {
                Self {
                    owner_sid: TEST_OWNER_SID.to_string(),
                    protected_dacl: true,
                    aces: vec![
                        WindowsDaclAce {
                            ace_type: WindowsAceType::Allow,
                            trustee_sid: TEST_OWNER_SID.to_string(),
                            access_mask: 0x1000_0000,
                        },
                        WindowsDaclAce {
                            ace_type: WindowsAceType::Allow,
                            trustee_sid: WINDOWS_SYSTEM_SID.to_string(),
                            access_mask: 0x1000_0000,
                        },
                    ],
                }
            }

            fn broad_everyone() -> Self {
                let mut acl = Self::owner_only();
                acl.aces.push(WindowsDaclAce {
                    ace_type: WindowsAceType::Allow,
                    trustee_sid: "S-1-1-0".to_string(),
                    access_mask: 0x8000_0000,
                });
                acl
            }

            fn unprotected() -> Self {
                let mut acl = Self::owner_only();
                acl.protected_dacl = false;
                acl
            }

            fn foreign_owner() -> Self {
                let mut acl = Self::owner_only();
                acl.owner_sid = FOREIGN_SID.to_string();
                acl
            }
        }

        #[derive(Clone, Debug)]
        enum MockEntryKind {
            Dir,
            File,
            Reparse,
        }

        #[derive(Clone, Debug)]
        struct MockEntry {
            kind: MockEntryKind,
            identity: WindowsFileIdentity,
            acl: MockAcl,
            bytes: Vec<u8>,
            reported_size_override: Option<u64>,
        }

        #[derive(Clone, Debug)]
        struct MockFileHandle {
            identity: WindowsFileIdentity,
            acl: MockAcl,
            bytes: Vec<u8>,
            path: PathBuf,
        }

        struct MockPrivateObjectFs {
            entries: BTreeMap<PathBuf, MockEntry>,
            next_id: u64,
            created_dirs_log: Vec<PathBuf>,
            write_calls: usize,
            read_calls: usize,
            rollback_dir_attempts: Vec<(PathBuf, WindowsFileIdentity, bool)>,
            rollback_file_attempts: Vec<(PathBuf, WindowsFileIdentity, bool)>,
            fail_protect_dir_at: Option<PathBuf>,
            swap_dir_on_protect_at: Option<PathBuf>,
            race_already_exists_dir: Option<(PathBuf, MockEntry)>,
            fail_protect_file_at: Option<PathBuf>,
            swap_file_on_protect_at: Option<(PathBuf, Vec<u8>)>,
            swap_file_on_write_at: Option<(PathBuf, Vec<u8>)>,
            swap_file_on_open_verify_at: Option<(PathBuf, Vec<u8>)>,
            swap_parent_on_open_verify_at: Option<PathBuf>,
            fail_write_at: Option<PathBuf>,
        }

        impl MockPrivateObjectFs {
            fn new() -> Self {
                Self {
                    entries: BTreeMap::new(),
                    next_id: 100,
                    created_dirs_log: Vec::new(),
                    write_calls: 0,
                    read_calls: 0,
                    rollback_dir_attempts: Vec::new(),
                    rollback_file_attempts: Vec::new(),
                    fail_protect_dir_at: None,
                    swap_dir_on_protect_at: None,
                    race_already_exists_dir: None,
                    fail_protect_file_at: None,
                    swap_file_on_protect_at: None,
                    swap_file_on_write_at: None,
                    swap_file_on_open_verify_at: None,
                    swap_parent_on_open_verify_at: None,
                    fail_write_at: None,
                }
            }

            fn alloc_id(&mut self) -> WindowsFileIdentity {
                self.next_id += 1;
                WindowsFileIdentity::from_file_index_64(0xCAFE_BABE, 0, self.next_id as u32)
                    .expect("non-zero mock identity")
            }

            fn insert_dir(&mut self, path: impl AsRef<Path>, acl: MockAcl) -> WindowsFileIdentity {
                let id = self.alloc_id();
                self.entries.insert(
                    path.as_ref().to_path_buf(),
                    MockEntry {
                        kind: MockEntryKind::Dir,
                        identity: id,
                        acl,
                        bytes: Vec::new(),
                        reported_size_override: None,
                    },
                );
                id
            }

            fn insert_reparse(&mut self, path: impl AsRef<Path>) -> WindowsFileIdentity {
                let id = self.alloc_id();
                self.entries.insert(
                    path.as_ref().to_path_buf(),
                    MockEntry {
                        kind: MockEntryKind::Reparse,
                        identity: id,
                        acl: MockAcl::owner_only(),
                        bytes: Vec::new(),
                        reported_size_override: None,
                    },
                );
                id
            }

            fn insert_file(
                &mut self,
                path: impl AsRef<Path>,
                acl: MockAcl,
                bytes: &[u8],
            ) -> WindowsFileIdentity {
                let id = self.alloc_id();
                self.entries.insert(
                    path.as_ref().to_path_buf(),
                    MockEntry {
                        kind: MockEntryKind::File,
                        identity: id,
                        acl,
                        bytes: bytes.to_vec(),
                        reported_size_override: None,
                    },
                );
                id
            }

            fn audit_acl(
                acl: &MockAcl,
                path: &Path,
                stage: &'static str,
            ) -> Result<(), PatmatError> {
                let audit = audit_owner_only_dacl(
                    &acl.owner_sid,
                    TEST_OWNER_SID,
                    acl.protected_dacl,
                    &acl.aces,
                );
                if !audit.ok {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "unsafe Windows ACL on {}: {}",
                            path.display(),
                            audit.reason.unwrap_or_default()
                        ),
                    )
                    .with_stage(stage));
                }
                Ok(())
            }
        }

        impl PrivateObjectOps for MockPrivateObjectFs {
            type FileHandle = MockFileHandle;

            fn inspect_dir(
                &mut self,
                path: &Path,
            ) -> Result<WindowsInspectedObject, WindowsIdentityError> {
                match self.entries.get(path) {
                    None => Err(WindowsIdentityError::NotFound),
                    Some(entry) => match entry.kind {
                        MockEntryKind::Dir => Ok(WindowsInspectedObject {
                            kind: WindowsObjectKind::Directory,
                            identity: entry.identity,
                            file_size: 0,
                        }),
                        MockEntryKind::Reparse => Err(WindowsIdentityError::ReparsePoint),
                        MockEntryKind::File => Err(WindowsIdentityError::WrongObjectKind {
                            expected: WindowsObjectKind::Directory,
                            actual_attributes: 0x80,
                            actual_file_type: 1,
                        }),
                    },
                }
            }

            fn verify_dir_owner_only_bound(
                &mut self,
                path: &Path,
                expected_identity: WindowsFileIdentity,
                stage: &'static str,
            ) -> Result<(), PatmatError> {
                let Some(entry) = self.entries.get(path) else {
                    return Err(PatmatError::new(ErrorCode::AuthDenied, "dir disappeared")
                        .with_stage(stage));
                };
                if !matches!(entry.kind, MockEntryKind::Dir) {
                    return Err(PatmatError::new(ErrorCode::AuthDenied, "not a directory")
                        .with_stage(stage));
                }
                verify_identity_matches(expected_identity, entry.identity).map_err(|e| {
                    PatmatError::new(ErrorCode::AuthDenied, e.to_string()).with_stage(stage)
                })?;
                Self::audit_acl(&entry.acl, path, stage)
            }

            fn create_dir_new(&mut self, path: &Path) -> std::io::Result<()> {
                if let Some((race_path, race_entry)) = self.race_already_exists_dir.take() {
                    if race_path == path {
                        self.entries.insert(race_path, race_entry);
                        return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
                    }
                    self.race_already_exists_dir = Some((race_path, race_entry));
                }
                if self.entries.contains_key(path) {
                    return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
                }
                let id = self.alloc_id();
                self.entries.insert(
                    path.to_path_buf(),
                    MockEntry {
                        kind: MockEntryKind::Dir,
                        identity: id,
                        acl: MockAcl::owner_only(),
                        bytes: Vec::new(),
                        reported_size_override: None,
                    },
                );
                self.created_dirs_log.push(path.to_path_buf());
                Ok(())
            }

            fn protect_and_verify_new_dir(
                &mut self,
                path: &Path,
                expected_identity: WindowsFileIdentity,
                stage: &'static str,
            ) -> Result<(), PatmatError> {
                if self.swap_dir_on_protect_at.as_deref() == Some(path) {
                    // Simulate attacker replacing the newly created dir with a different dir.
                    let swapped_id = self.alloc_id();
                    self.entries.insert(
                        path.to_path_buf(),
                        MockEntry {
                            kind: MockEntryKind::Dir,
                            identity: swapped_id,
                            acl: MockAcl::owner_only(),
                            bytes: b"SWAPPED_DIR_MARKER".to_vec(),
                            reported_size_override: None,
                        },
                    );
                }
                if self.fail_protect_dir_at.as_deref() == Some(path) {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        "injected directory DACL protection failure",
                    )
                    .with_stage(stage));
                }
                self.verify_dir_owner_only_bound(path, expected_identity, stage)
            }

            fn remove_empty_dir_if_identity_matches(
                &mut self,
                path: &Path,
                expected: WindowsFileIdentity,
            ) -> Result<bool, WindowsIdentityError> {
                match self.entries.get(path) {
                    None => {
                        self.rollback_dir_attempts
                            .push((path.to_path_buf(), expected, false));
                        Ok(false)
                    }
                    Some(entry) => {
                        if matches!(entry.kind, MockEntryKind::Reparse) {
                            self.rollback_dir_attempts
                                .push((path.to_path_buf(), expected, false));
                            return Err(WindowsIdentityError::ReparsePoint);
                        }
                        if !matches!(entry.kind, MockEntryKind::Dir) {
                            self.rollback_dir_attempts
                                .push((path.to_path_buf(), expected, false));
                            return Err(WindowsIdentityError::WrongObjectKind {
                                expected: WindowsObjectKind::Directory,
                                actual_attributes: 0x80,
                                actual_file_type: 1,
                            });
                        }
                        if entry.identity != expected {
                            let actual = entry.identity;
                            self.rollback_dir_attempts
                                .push((path.to_path_buf(), expected, false));
                            return Err(WindowsIdentityError::IdentityMismatch {
                                expected,
                                actual,
                            });
                        }
                        self.entries.remove(path);
                        self.rollback_dir_attempts
                            .push((path.to_path_buf(), expected, true));
                        Ok(true)
                    }
                }
            }

            fn create_file_new_exclusive(
                &mut self,
                path: &Path,
                stage: &'static str,
            ) -> Result<(Self::FileHandle, WindowsInspectedObject), PatmatError> {
                if self.entries.contains_key(path) {
                    return Err(PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("file already exists: {}", path.display()),
                    )
                    .with_stage(stage));
                }
                let id = self.alloc_id();
                let acl = MockAcl::owner_only();
                self.entries.insert(
                    path.to_path_buf(),
                    MockEntry {
                        kind: MockEntryKind::File,
                        identity: id,
                        acl: acl.clone(),
                        bytes: Vec::new(),
                        reported_size_override: None,
                    },
                );
                let inspected = WindowsInspectedObject {
                    kind: WindowsObjectKind::RegularFile,
                    identity: id,
                    file_size: 0,
                };
                let handle = MockFileHandle {
                    identity: id,
                    acl,
                    bytes: Vec::new(),
                    path: path.to_path_buf(),
                };
                Ok((handle, inspected))
            }

            fn protect_and_verify_new_file(
                &mut self,
                file: &Self::FileHandle,
                path: &Path,
                expected_identity: WindowsFileIdentity,
                stage: &'static str,
            ) -> Result<(), PatmatError> {
                if let Some((swap_path, victim_bytes)) = self.swap_file_on_protect_at.take() {
                    if swap_path == path {
                        let swapped_id = self.alloc_id();
                        self.entries.insert(
                            swap_path,
                            MockEntry {
                                kind: MockEntryKind::File,
                                identity: swapped_id,
                                acl: MockAcl::owner_only(),
                                bytes: victim_bytes,
                                reported_size_override: None,
                            },
                        );
                    } else {
                        self.swap_file_on_protect_at = Some((swap_path, victim_bytes));
                    }
                }
                if self.fail_protect_file_at.as_deref() == Some(path) {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        "injected file DACL protection failure",
                    )
                    .with_stage(stage));
                }
                verify_identity_matches(expected_identity, file.identity).map_err(|e| {
                    PatmatError::new(ErrorCode::AuthDenied, e.to_string()).with_stage(stage)
                })?;
                Self::audit_acl(&file.acl, path, stage)?;
                let Some(entry) = self.entries.get(path) else {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        "newly created file disappeared during protection",
                    )
                    .with_stage(stage));
                };
                verify_identity_matches(expected_identity, entry.identity).map_err(|e| {
                    PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!("newly created file changed identity during protection: {e}"),
                    )
                    .with_stage(stage)
                })
            }

            fn write_all_to_file(
                &mut self,
                file: &mut Self::FileHandle,
                bytes: &[u8],
                _sync: bool,
            ) -> std::io::Result<()> {
                self.write_calls += 1;
                if let Some((swap_path, victim_bytes)) = self.swap_file_on_write_at.take() {
                    if swap_path == file.path {
                        let swapped_id = self.alloc_id();
                        self.entries.insert(
                            swap_path,
                            MockEntry {
                                kind: MockEntryKind::File,
                                identity: swapped_id,
                                acl: MockAcl::owner_only(),
                                bytes: victim_bytes,
                                reported_size_override: None,
                            },
                        );
                    } else {
                        self.swap_file_on_write_at = Some((swap_path, victim_bytes));
                    }
                }
                if self.fail_write_at.as_deref() == Some(file.path.as_path()) {
                    return Err(std::io::Error::other("injected disk write failure"));
                }
                file.bytes.extend_from_slice(bytes);
                if let Some(entry) = self.entries.get_mut(&file.path) {
                    if entry.identity == file.identity {
                        entry.bytes = file.bytes.clone();
                    }
                }
                Ok(())
            }

            fn remove_regular_file_if_identity_matches(
                &mut self,
                path: &Path,
                expected: WindowsFileIdentity,
            ) -> Result<bool, WindowsIdentityError> {
                match self.entries.get(path) {
                    None => {
                        self.rollback_file_attempts
                            .push((path.to_path_buf(), expected, false));
                        Ok(false)
                    }
                    Some(entry) => {
                        if matches!(entry.kind, MockEntryKind::Reparse) {
                            self.rollback_file_attempts
                                .push((path.to_path_buf(), expected, false));
                            return Err(WindowsIdentityError::ReparsePoint);
                        }
                        if !matches!(entry.kind, MockEntryKind::File) {
                            self.rollback_file_attempts
                                .push((path.to_path_buf(), expected, false));
                            return Err(WindowsIdentityError::WrongObjectKind {
                                expected: WindowsObjectKind::RegularFile,
                                actual_attributes: 0x10,
                                actual_file_type: 1,
                            });
                        }
                        if entry.identity != expected {
                            let actual = entry.identity;
                            self.rollback_file_attempts
                                .push((path.to_path_buf(), expected, false));
                            return Err(WindowsIdentityError::IdentityMismatch {
                                expected,
                                actual,
                            });
                        }
                        self.entries.remove(path);
                        self.rollback_file_attempts
                            .push((path.to_path_buf(), expected, true));
                        Ok(true)
                    }
                }
            }

            fn open_existing_file_no_reparse(
                &mut self,
                path: &Path,
            ) -> Result<(Self::FileHandle, WindowsInspectedObject), WindowsIdentityError>
            {
                match self.entries.get(path) {
                    None => Err(WindowsIdentityError::NotFound),
                    Some(entry) => match entry.kind {
                        MockEntryKind::Reparse => Err(WindowsIdentityError::ReparsePoint),
                        MockEntryKind::Dir => Err(WindowsIdentityError::WrongObjectKind {
                            expected: WindowsObjectKind::RegularFile,
                            actual_attributes: 0x10,
                            actual_file_type: 1,
                        }),
                        MockEntryKind::File => {
                            let file_size = entry
                                .reported_size_override
                                .unwrap_or(entry.bytes.len() as u64);
                            let handle = MockFileHandle {
                                identity: entry.identity,
                                acl: entry.acl.clone(),
                                bytes: entry.bytes.clone(),
                                path: path.to_path_buf(),
                            };
                            let inspected = WindowsInspectedObject {
                                kind: WindowsObjectKind::RegularFile,
                                identity: entry.identity,
                                file_size,
                            };
                            Ok((handle, inspected))
                        }
                    },
                }
            }

            fn verify_open_file_owner_only_bound(
                &mut self,
                file: &Self::FileHandle,
                path: &Path,
                expected_identity: WindowsFileIdentity,
                stage: &'static str,
            ) -> Result<(), PatmatError> {
                if let Some((swap_path, swapped_bytes)) = self.swap_file_on_open_verify_at.take() {
                    if swap_path == path {
                        let swapped_id = self.alloc_id();
                        self.entries.insert(
                            swap_path,
                            MockEntry {
                                kind: MockEntryKind::File,
                                identity: swapped_id,
                                acl: MockAcl::owner_only(),
                                bytes: swapped_bytes,
                                reported_size_override: None,
                            },
                        );
                    } else {
                        self.swap_file_on_open_verify_at = Some((swap_path, swapped_bytes));
                    }
                }
                if let Some(parent_path) = self.swap_parent_on_open_verify_at.take() {
                    let swapped_id = self.alloc_id();
                    self.entries.insert(
                        parent_path,
                        MockEntry {
                            kind: MockEntryKind::Dir,
                            identity: swapped_id,
                            acl: MockAcl::owner_only(),
                            bytes: Vec::new(),
                            reported_size_override: None,
                        },
                    );
                }
                verify_identity_matches(expected_identity, file.identity).map_err(|e| {
                    PatmatError::new(ErrorCode::AuthDenied, e.to_string()).with_stage(stage)
                })?;
                // Audit DACL strictly on the opened handle (not the path!).
                Self::audit_acl(&file.acl, path, stage)?;
                let Some(entry) = self.entries.get(path) else {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        "file disappeared during handle verification",
                    )
                    .with_stage(stage));
                };
                verify_identity_matches(expected_identity, entry.identity).map_err(|e| {
                    PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!("file changed identity during handle verification: {e}"),
                    )
                    .with_stage(stage)
                })
            }

            fn read_file_bounded(
                &mut self,
                file: &mut Self::FileHandle,
                max_bytes: u64,
            ) -> std::io::Result<Vec<u8>> {
                self.read_calls += 1;
                let cap = max_bytes.saturating_add(1) as usize;
                Ok(file.bytes.iter().copied().take(cap).collect())
            }
        }

        fn seed_clean_base(fs: &mut MockPrivateObjectFs) -> PathBuf {
            // Simulate existing OS ancestors (like /users/alice/local) that have default OS ACLs.
            fs.insert_dir("/users", MockAcl::broad_everyone());
            fs.insert_dir("/users/alice", MockAcl::broad_everyone());
            fs.insert_dir("/users/alice/local", MockAcl::broad_everyone());
            PathBuf::from("/users/alice/local")
        }

        #[test]
        fn protection_failure_performs_zero_write_and_rolls_back_empty_file() {
            let mut fs = MockPrivateObjectFs::new();
            let base = seed_clean_base(&mut fs);
            let state_dir = base.join("patmat").join("state");
            ensure_private_dir_with_ops(&mut fs, &state_dir, "daemon").unwrap();

            let secret_file = state_dir.join("attach.tok");
            fs.fail_protect_file_at = Some(secret_file.clone());

            let err = write_private_file_exclusive_with_ops(
                &mut fs,
                &secret_file,
                b"TOP_SECRET_ATTACH_TOKEN",
                true,
                "dsh",
            )
            .expect_err("DACL protection failure must fail closed");
            assert_eq!(err.code, ErrorCode::AuthDenied);
            assert_eq!(
                fs.write_calls, 0,
                "protection failure MUST NOT write a single byte"
            );
            assert!(
                !fs.entries.contains_key(&secret_file),
                "empty identity-matched file must be rolled back"
            );
            assert_eq!(fs.rollback_file_attempts.len(), 1);
            assert!(fs.rollback_file_attempts[0].2);
        }

        #[test]
        fn object_swap_rollback_never_deletes_swapped_file_or_directory() {
            // 1. File swapped during protection -> zero write AND swapped victim survives rollback!
            let mut fs = MockPrivateObjectFs::new();
            let base = seed_clean_base(&mut fs);
            let state_dir = base.join("patmat").join("state");
            ensure_private_dir_with_ops(&mut fs, &state_dir, "daemon").unwrap();

            let tok_path = state_dir.join("dt.tok");
            fs.swap_file_on_protect_at = Some((tok_path.clone(), b"VICTIM_FILE_DATA".to_vec()));

            let err = write_private_file_exclusive_with_ops(
                &mut fs,
                &tok_path,
                b"SECRET_PAYLOAD",
                true,
                "dsh",
            )
            .expect_err("swapped file must fail identity verification");
            assert_eq!(err.code, ErrorCode::AuthDenied);
            assert_eq!(fs.write_calls, 0, "swapped file must receive zero writes");
            let surviving = fs
                .entries
                .get(&tok_path)
                .expect("rollback MUST NOT delete swapped victim file");
            assert_eq!(surviving.bytes, b"VICTIM_FILE_DATA");
            assert_eq!(fs.rollback_file_attempts.len(), 1);
            assert!(
                !fs.rollback_file_attempts[0].2,
                "identity mismatch must refuse rollback deletion"
            );

            // 2. File swapped during write failure -> swapped victim survives rollback!
            let tok_path2 = state_dir.join("dt2.tok");
            fs.swap_file_on_write_at = Some((tok_path2.clone(), b"VICTIM_2".to_vec()));
            fs.fail_write_at = Some(tok_path2.clone());
            let err2 = write_private_file_exclusive_with_ops(
                &mut fs,
                &tok_path2,
                b"PAYLOAD_2",
                true,
                "dsh",
            )
            .expect_err("write failure must fail closed");
            assert_eq!(err2.code, ErrorCode::DaemonUnavailable);
            assert_eq!(
                fs.entries
                    .get(&tok_path2)
                    .expect("rollback after write error MUST NOT delete swapped victim")
                    .bytes,
                b"VICTIM_2"
            );

            // 3. Multi-level directory creation: leaf swapped during protection -> swapped leaf
            //    SURVIVES while unswapped newly-created parent IS rolled back, and pre-existing
            //    base stays untouched!
            let mut fs_dir = MockPrivateObjectFs::new();
            let base_dir = seed_clean_base(&mut fs_dir);
            let profiles_dir = base_dir.join("dsh-home").join("profiles");
            let acp_dir = profiles_dir.join("acp");
            fs_dir.swap_dir_on_protect_at = Some(acp_dir.clone());

            let dir_err = ensure_private_dir_with_ops(&mut fs_dir, &acp_dir, "dsh")
                .expect_err("swapped newly-created dir must fail closed");
            assert!(matches!(dir_err, WindowsPrivateDirError::Integrity(_)));
            // Swapped leaf dir MUST survive rollback!
            let surviving_leaf = fs_dir
                .entries
                .get(&acp_dir)
                .expect("rollback MUST NOT delete swapped directory");
            assert_eq!(surviving_leaf.bytes, b"SWAPPED_DIR_MARKER");
            // Unswapped newly-created parent dirs (`profiles` and `dsh-home`) were rolled back
            // (by identity match), while pre-existing `base_dir` was NEVER touched!
            assert!(!fs_dir.entries.contains_key(&profiles_dir));
            assert!(!fs_dir.entries.contains_key(&base_dir.join("dsh-home")));
            assert!(fs_dir.entries.contains_key(&base_dir));
        }

        #[test]
        fn private_dir_creates_sensitive_parents_top_down_rechecks_already_exists_and_rejects_broad_or_reparse()
         {
            let mut fs = MockPrivateObjectFs::new();
            let base = seed_clean_base(&mut fs);
            let acp = base.join("dsh").join("profiles").join("acp");

            // 1. Multi-level creation creates each missing dir individually top-down (no create_dir_all).
            let (inspected, created) = ensure_private_dir_with_ops(&mut fs, &acp, "dsh").unwrap();
            assert_eq!(inspected.kind, WindowsObjectKind::Directory);
            assert_eq!(
                fs.created_dirs_log,
                vec![
                    base.join("dsh"),
                    base.join("dsh").join("profiles"),
                    acp.clone()
                ]
            );
            assert_eq!(
                created.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(),
                fs.created_dirs_log
            );
            assert_eq!(created.last().unwrap().1, inspected.identity);

            // 2. Existing broad-ACL leaf directory is rejected as Integrity(AuthDenied).
            let broad_dir = base.join("broad-state");
            fs.insert_dir(&broad_dir, MockAcl::broad_everyone());
            match ensure_private_dir_with_ops(&mut fs, &broad_dir, "daemon") {
                Err(WindowsPrivateDirError::Integrity(e)) => {
                    assert_eq!(e.code, ErrorCode::AuthDenied)
                }
                other => panic!("expected Integrity(AuthDenied), got {other:?}"),
            }

            // 3. `AlreadyExists` race with broad ACL is rejected and does NOT delete the raced dir.
            let raced_parent = base.join("race-root");
            let raced_leaf = raced_parent.join("leaf");
            let raced_id = fs.alloc_id();
            fs.race_already_exists_dir = Some((
                raced_leaf.clone(),
                MockEntry {
                    kind: MockEntryKind::Dir,
                    identity: raced_id,
                    acl: MockAcl::broad_everyone(),
                    bytes: Vec::new(),
                    reported_size_override: None,
                },
            ));
            match ensure_private_dir_with_ops(&mut fs, &raced_leaf, "dsh") {
                Err(WindowsPrivateDirError::Integrity(e)) => {
                    assert_eq!(e.code, ErrorCode::AuthDenied)
                }
                other => panic!(
                    "expected Integrity(AuthDenied) on broad AlreadyExists race, got {other:?}"
                ),
            }
            // Newly-created `raced_parent` rolled back, raced_leaf NOT deleted!
            assert!(!fs.entries.contains_key(&raced_parent));
            assert!(fs.entries.contains_key(&raced_leaf));

            // 4. `AlreadyExists` race with valid owner-only directory succeeds cleanly.
            let ok_raced = base.join("race-ok");
            let ok_raced_id = fs.alloc_id();
            fs.race_already_exists_dir = Some((
                ok_raced.clone(),
                MockEntry {
                    kind: MockEntryKind::Dir,
                    identity: ok_raced_id,
                    acl: MockAcl::owner_only(),
                    bytes: Vec::new(),
                    reported_size_override: None,
                },
            ));
            let (raced_info, raced_created) =
                ensure_private_dir_with_ops(&mut fs, &ok_raced, "dsh").unwrap();
            assert_eq!(raced_info.identity, ok_raced_id);
            assert!(
                raced_created.is_empty(),
                "AlreadyExists-raced directory must never be reported as newly created"
            );

            // 5. Reparse-point ancestor and `..` traversal are rejected as Integrity(AuthDenied).
            let junction = base.join("junction-dir");
            fs.insert_reparse(&junction);
            assert!(matches!(
                ensure_private_dir_with_ops(&mut fs, &junction.join("child"), "dsh"),
                Err(WindowsPrivateDirError::Integrity(e)) if e.code == ErrorCode::AuthDenied
            ));
            assert!(matches!(
                ensure_private_dir_with_ops(&mut fs, &base.join("..").join("escape"), "dsh"),
                Err(WindowsPrivateDirError::Integrity(e)) if e.code == ErrorCode::AuthDenied
            ));

            // 6. Regular-file strict ancestor classifies as OsIo (matching `paths.rs`), whereas
            //    regular-file leaf classifies as Integrity.
            let blocker = base.join("regular-file");
            fs.insert_file(&blocker, MockAcl::owner_only(), b"x");
            assert!(matches!(
                ensure_private_dir_with_ops(&mut fs, &blocker.join("child"), "daemon"),
                Err(WindowsPrivateDirError::OsIo { .. })
            ));
            assert!(matches!(
                ensure_private_dir_with_ops(&mut fs, &blocker, "daemon"),
                Err(WindowsPrivateDirError::Integrity(_))
            ));
        }

        #[test]
        fn existing_private_file_open_read_accepts_valid_and_rejects_broad_reparse_swap_and_oversized()
         {
            let mut fs = MockPrivateObjectFs::new();
            let base = seed_clean_base(&mut fs);
            let state_dir = base.join("patmat").join("state");
            ensure_private_dir_with_ops(&mut fs, &state_dir, "daemon").unwrap();

            // 1. Valid existing private file is readable and returns exact bytes + identity.
            let gate_path = state_dir.join("queue-resume-gate.json");
            let payload = br#"{"paused":true,"max_paused_queue_seq":42}"#;
            let written =
                write_private_file_exclusive_with_ops(&mut fs, &gate_path, payload, true, "daemon")
                    .unwrap();
            let (read_bytes, read_info) =
                read_existing_private_file_bounded_with_ops(&mut fs, &gate_path, 4096, "daemon")
                    .unwrap()
                    .expect("valid private file must be readable");
            assert_eq!(read_bytes, payload);
            assert_eq!(read_info.identity, written.identity);
            assert_eq!(fs.read_calls, 1);

            // 2. Missing file under clean ancestors returns Ok(None).
            let absent = state_dir.join("missing.json");
            assert!(
                read_existing_private_file_bounded_with_ops(&mut fs, &absent, 4096, "daemon")
                    .unwrap()
                    .is_none()
            );
            let absent_deep = base.join("not-yet-created").join("gate.json");
            assert!(
                read_existing_private_file_bounded_with_ops(&mut fs, &absent_deep, 4096, "daemon")
                    .unwrap()
                    .is_none()
            );

            // 3. Broad permissions, unprotected DACL, and foreign owner are ALL rejected with ZERO reads.
            for (name, bad_acl) in [
                ("broad.json", MockAcl::broad_everyone()),
                ("unprotected.json", MockAcl::unprotected()),
                ("foreign.json", MockAcl::foreign_owner()),
            ] {
                let p = state_dir.join(name);
                fs.insert_file(&p, bad_acl, b"{}");
                let reads_before = fs.read_calls;
                let err = read_existing_private_file_bounded_with_ops(&mut fs, &p, 4096, "daemon")
                    .expect_err("broad/unprotected/foreign private file must be rejected");
                assert_eq!(err.code, ErrorCode::AuthDenied);
                assert_eq!(
                    fs.read_calls, reads_before,
                    "rejected ACL file {name} must not be read"
                );
            }

            // 4. Reparse leaf AND reparse ancestor (even when leaf is missing!) are rejected fail-closed.
            let link_file = state_dir.join("link.json");
            fs.insert_reparse(&link_file);
            assert_eq!(
                read_existing_private_file_bounded_with_ops(&mut fs, &link_file, 4096, "daemon")
                    .unwrap_err()
                    .code,
                ErrorCode::AuthDenied
            );
            let link_dir = base.join("link-state");
            fs.insert_reparse(&link_dir);
            assert_eq!(
                read_existing_private_file_bounded_with_ops(
                    &mut fs,
                    &link_dir.join("queue-resume-gate.json"),
                    4096,
                    "daemon"
                )
                .unwrap_err()
                .code,
                ErrorCode::AuthDenied
            );

            // 5. File swapped between open and handle verification -> rejected with ZERO reads.
            let reads_before_swap = fs.read_calls;
            fs.swap_file_on_open_verify_at =
                Some((gate_path.clone(), b"{\"paused\":false}".to_vec()));
            let swap_err =
                read_existing_private_file_bounded_with_ops(&mut fs, &gate_path, 4096, "daemon")
                    .expect_err("file identity swap during handle verify must fail closed");
            assert_eq!(swap_err.code, ErrorCode::AuthDenied);
            assert_eq!(fs.read_calls, reads_before_swap);

            // 6. Parent swapped during open -> rejected with ZERO reads.
            let gate_path2 = state_dir.join("gate2.json");
            fs.insert_file(&gate_path2, MockAcl::owner_only(), payload);
            fs.swap_parent_on_open_verify_at = Some(state_dir.clone());
            let parent_swap_err =
                read_existing_private_file_bounded_with_ops(&mut fs, &gate_path2, 4096, "daemon")
                    .expect_err("parent directory swap during open must fail closed");
            assert_eq!(parent_swap_err.code, ErrorCode::AuthDenied);
            assert_eq!(fs.read_calls, reads_before_swap);

            // 7. Oversized file (either by initial size or concurrent growth past max_bytes) rejected.
            let big = state_dir.join("big.json");
            fs.insert_file(&big, MockAcl::owner_only(), b"0123456789");
            let big_err = read_existing_private_file_bounded_with_ops(&mut fs, &big, 5, "daemon")
                .expect_err("oversized file must be rejected");
            assert_eq!(big_err.code, ErrorCode::MessageTooLarge);
            assert!(big_err.message.contains("exceeds max size"));

            let growing = state_dir.join("growing.json");
            fs.insert_file(&growing, MockAcl::owner_only(), b"0123456789");
            fs.entries.get_mut(&growing).unwrap().reported_size_override = Some(4);
            let grow_err =
                read_existing_private_file_bounded_with_ops(&mut fs, &growing, 5, "daemon")
                    .expect_err("file growing past max_bytes must be rejected");
            assert_eq!(grow_err.code, ErrorCode::MessageTooLarge);
            assert!(grow_err.message.contains("exceeds max size"));
        }

        #[test]
        fn ensure_private_dir_with_ops_tracks_only_newly_created_dirs_in_order_and_excludes_existing_or_raced()
         {
            let mut fs = MockPrivateObjectFs::new();
            let base = seed_clean_base(&mut fs);

            // 1. Fresh multi-level tree under pre-existing base records ONLY newly created dirs
            //    in exact top-down creation order with exact WindowsFileIdentity.
            let lvl1 = base.join("lvl1");
            let lvl2 = lvl1.join("lvl2");
            let lvl3 = lvl2.join("lvl3");
            let (inspected, created) = ensure_private_dir_with_ops(&mut fs, &lvl3, "dsh").unwrap();
            let expected_created = vec![
                (lvl1.clone(), fs.entries.get(&lvl1).unwrap().identity),
                (lvl2.clone(), fs.entries.get(&lvl2).unwrap().identity),
                (lvl3.clone(), fs.entries.get(&lvl3).unwrap().identity),
            ];
            assert_eq!(created, expected_created);
            assert_eq!(inspected.identity, expected_created[2].1);

            // 2. Re-running on an already-existing verified dir returns an empty created stack.
            let (recheck, recheck_created) =
                ensure_private_dir_with_ops(&mut fs, &lvl3, "dsh").unwrap();
            assert_eq!(recheck.identity, inspected.identity);
            assert!(recheck_created.is_empty());

            // 3. Partial extension beneath pre-existing dirs returns ONLY the newly added dirs,
            //    and reverse rollback removes ONLY those newly added dirs while preserving parents.
            let ext1 = lvl3.join("ext1");
            let ext2 = ext1.join("ext2");
            let (ext_inspected, ext_created) =
                ensure_private_dir_with_ops(&mut fs, &ext2, "dsh").unwrap();
            assert_eq!(
                ext_created,
                vec![
                    (ext1.clone(), fs.entries.get(&ext1).unwrap().identity),
                    (ext2.clone(), fs.entries.get(&ext2).unwrap().identity),
                ]
            );
            assert_eq!(ext_inspected.identity, ext_created[1].1);

            fs.rollback_dir_attempts.clear();
            rollback_created_dirs(&mut fs, ext_created.clone());
            assert_eq!(
                fs.rollback_dir_attempts,
                vec![
                    (ext2.clone(), ext_created[1].1, true),
                    (ext1.clone(), ext_created[0].1, true),
                ],
                "rollback must remove newly created dirs in strict reverse creation order"
            );
            assert!(!fs.entries.contains_key(&ext2));
            assert!(!fs.entries.contains_key(&ext1));
            assert!(fs.entries.contains_key(&lvl3));
            assert!(fs.entries.contains_key(&lvl2));
            assert!(fs.entries.contains_key(&lvl1));

            // 4. Concurrent `AlreadyExists` race on an intermediate ancestor excludes the raced
            //    ancestor from `created` while recording newly created descendants beneath it;
            //    rolling back `created` preserves the raced ancestor untouched.
            let raced_mid = base.join("race-mid");
            let child1 = raced_mid.join("child1");
            let child2 = child1.join("child2");
            let raced_mid_id = fs.alloc_id();
            fs.race_already_exists_dir = Some((
                raced_mid.clone(),
                MockEntry {
                    kind: MockEntryKind::Dir,
                    identity: raced_mid_id,
                    acl: MockAcl::owner_only(),
                    bytes: Vec::new(),
                    reported_size_override: None,
                },
            ));
            let (child_inspected, race_created) =
                ensure_private_dir_with_ops(&mut fs, &child2, "dsh").unwrap();
            assert_eq!(
                race_created,
                vec![
                    (child1.clone(), fs.entries.get(&child1).unwrap().identity),
                    (child2.clone(), fs.entries.get(&child2).unwrap().identity),
                ],
                "concurrent AlreadyExists ancestor must NOT be recorded in created stack"
            );
            assert_eq!(child_inspected.identity, race_created[1].1);

            fs.rollback_dir_attempts.clear();
            rollback_created_dirs(&mut fs, race_created.clone());
            assert_eq!(
                fs.rollback_dir_attempts,
                vec![
                    (child2.clone(), race_created[1].1, true),
                    (child1.clone(), race_created[0].1, true),
                ]
            );
            assert!(!fs.entries.contains_key(&child2));
            assert!(!fs.entries.contains_key(&child1));
            assert_eq!(
                fs.entries
                    .get(&raced_mid)
                    .expect("concurrently created ancestor must survive rollback")
                    .identity,
                raced_mid_id
            );

            // 5. Reverse rollback checks identity on every entry: a swapped leaf survives while
            //    unswapped newly-created parent is rolled back and pre-existing base is untouched.
            let rb_parent = base.join("rb-parent");
            let rb_leaf = rb_parent.join("rb-leaf");
            let (_rb_info, rb_created) =
                ensure_private_dir_with_ops(&mut fs, &rb_leaf, "dsh").unwrap();
            assert_eq!(rb_created.len(), 2);
            let swapped_leaf_id = fs.alloc_id();
            fs.entries.insert(
                rb_leaf.clone(),
                MockEntry {
                    kind: MockEntryKind::Dir,
                    identity: swapped_leaf_id,
                    acl: MockAcl::owner_only(),
                    bytes: b"SWAPPED_VICTIM".to_vec(),
                    reported_size_override: None,
                },
            );

            fs.rollback_dir_attempts.clear();
            rollback_created_dirs(&mut fs, rb_created.clone());
            assert_eq!(
                fs.rollback_dir_attempts,
                vec![
                    (rb_leaf.clone(), rb_created[1].1, false),
                    (rb_parent.clone(), rb_created[0].1, true),
                ]
            );
            let surviving_swapped = fs
                .entries
                .get(&rb_leaf)
                .expect("swapped directory must NOT be deleted by rollback");
            assert_eq!(surviving_swapped.identity, swapped_leaf_id);
            assert_eq!(surviving_swapped.bytes, b"SWAPPED_VICTIM");
            assert!(!fs.entries.contains_key(&rb_parent));
            assert!(fs.entries.contains_key(&base));
        }
    }

    #[cfg(windows)]
    mod windows_native_private_object_tests {
        use super::*;
        use patmat_core::windows_file_identity::{
            inspect_dir_identity, remove_empty_dir_if_identity_matches,
        };
        use std::fs;
        use std::process::Command;
        use tempfile::TempDir;

        #[test]
        fn native_windows_private_dir_exclusive_file_and_handle_bound_read() {
            let tmp = TempDir::new().unwrap();

            // 1. Multi-level sensitive directory tree created without plain create_dir_all:
            //    both intermediate `profiles` and leaf `acp` have verified owner-only DACLs, and
            //    `ensure_private_dir_tree_with_created_windows` returns ONLY newly created dirs in
            //    creation order with exact WindowsFileIdentity.
            let dsh_home = tmp.path().join("dsh-home");
            let profiles = dsh_home.join("profiles");
            let acp = profiles.join("acp");
            let (acp_info, created) =
                ensure_private_dir_tree_with_created_windows(&acp, "dsh").unwrap();
            assert_eq!(acp_info.kind, WindowsObjectKind::Directory);
            assert_eq!(
                created,
                vec![
                    (
                        dsh_home.clone(),
                        inspect_dir_identity(&dsh_home).unwrap().identity
                    ),
                    (
                        profiles.clone(),
                        inspect_dir_identity(&profiles).unwrap().identity
                    ),
                    (acp.clone(), acp_info.identity),
                ]
            );
            verify_owner_only_path(&dsh_home, "dsh").unwrap();
            verify_owner_only_path(&profiles, "dsh").unwrap();
            verify_owner_only_path(&acp, "dsh").unwrap();
            // Idempotent re-verification on existing private dir succeeds and records 0 newly created dirs.
            let (recheck, recheck_created) =
                ensure_private_dir_tree_with_created_windows(&acp, "dsh").unwrap();
            assert_eq!(recheck.identity, acp_info.identity);
            assert!(recheck_created.is_empty());
            // Partial extension returns only the newly created child, not pre-existing ancestors.
            let temp_child = acp.join("ephemeral-child");
            let (child_info, child_created) =
                ensure_private_dir_tree_with_created_windows(&temp_child, "dsh").unwrap();
            assert_eq!(
                child_created,
                vec![(temp_child.clone(), child_info.identity)]
            );
            assert!(
                remove_empty_dir_if_identity_matches(&temp_child, child_info.identity).unwrap()
            );
            assert!(!temp_child.exists());
            assert!(acp.is_dir());

            // 2. Exclusive file write + handle-bound open/read round-trip.
            let secret_path = acp.join("plugin.mjs");
            let payload = b"export default {};\n";
            let written =
                write_private_file_exclusive_windows(&secret_path, payload, true, "dsh").unwrap();
            let dup = write_private_file_exclusive_windows(&secret_path, b"overwrite", true, "dsh")
                .expect_err("exclusive create must refuse existing file");
            assert_eq!(dup.code, ErrorCode::DaemonUnavailable);

            let (read_bytes, read_info) =
                read_existing_private_file_bounded_windows(&secret_path, 4096, "dsh")
                    .unwrap()
                    .expect("valid existing private file must be readable");
            assert_eq!(read_bytes, payload);
            assert_eq!(read_info.identity, written.identity);

            let verified = open_existing_private_file_windows(&secret_path, "dsh")
                .unwrap()
                .expect("open_existing_private_file_windows must open valid file");
            let handle_info =
                verify_owner_only_file_handle_windows(&verified.file, &secret_path, "dsh").unwrap();
            assert_eq!(handle_info.identity, written.identity);
            drop(verified);

            // 3. Broad permissions on existing file & directory are rejected fail-closed.
            let icacls_file = Command::new("icacls")
                .args([secret_path.to_str().unwrap(), "/grant", "*S-1-1-0:R"])
                .output();
            if icacls_file.is_ok_and(|out| out.status.success()) {
                let err = read_existing_private_file_bounded_windows(&secret_path, 4096, "dsh")
                    .expect_err("Everyone-readable file must fail handle-bound read");
                assert_eq!(err.code, ErrorCode::AuthDenied);
            }

            let open_dir = tmp.path().join("broad-dir");
            fs::create_dir(&open_dir).unwrap();
            let icacls_dir = Command::new("icacls")
                .args([open_dir.to_str().unwrap(), "/grant", "*S-1-1-0:R"])
                .output();
            if icacls_dir.is_ok_and(|out| out.status.success()) {
                let err = ensure_private_dir_tree_windows(&open_dir, "dsh")
                    .expect_err("Everyone-readable directory must be rejected");
                assert_eq!(err.code, ErrorCode::AuthDenied);
            }

            // 4. NTFS junction rejected both as file target and as ancestor.
            let target_dir = tmp.path().join("junction-target");
            fs::create_dir(&target_dir).unwrap();
            let junction = tmp.path().join("junction-ancestor");
            let mklink = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    junction.to_str().unwrap(),
                    target_dir.to_str().unwrap(),
                ])
                .output()
                .expect("spawn cmd mklink /J");
            assert!(mklink.status.success(), "mklink /J failed");
            assert_eq!(
                ensure_private_dir_tree_windows(&junction.join("sub"), "dsh")
                    .unwrap_err()
                    .code,
                ErrorCode::AuthDenied
            );
            assert_eq!(
                read_existing_private_file_bounded_windows(
                    &junction.join("gate.json"),
                    4096,
                    "dsh"
                )
                .unwrap_err()
                .code,
                ErrorCode::AuthDenied
            );
            let _ = fs::remove_dir(&junction);
        }
    }
}
