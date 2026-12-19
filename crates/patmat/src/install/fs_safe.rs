//! Safe filesystem primitives for `patmat install` / `patmat uninstall` (Issue #32):
//! - Read-only snapshot & symlink resolution (preserving symlinks, detecting loops & dangling links)
//! - Immutable, non-overwritable timestamped backups (`O_CREAT | O_EXCL`, `0700`/`0600`)
//! - Pre-write concurrency (TOCTOU) verification via SHA-256 & symlink metadata
//! - Atomic replacement in the resolved target directory with exact permission preservation
//! - Post-write read-back & parser re-validation

use std::fmt;
#[cfg(not(windows))]
use std::fs::DirBuilder;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::install::config::sha256_hex;
use crate::paths::effective_uid;

const MAX_SYMLINK_DEPTH: usize = 32;
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Structured filesystem protection error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsProtectError {
    DanglingSymlink {
        path: PathBuf,
        target: PathBuf,
    },
    SymlinkLoop {
        path: PathBuf,
    },
    NotRegularFile {
        path: PathBuf,
    },
    UnsafeDirectory {
        path: PathBuf,
        reason: String,
    },
    UnsafePermissions {
        path: PathBuf,
        reason: String,
    },
    ConcurrentModification {
        path: PathBuf,
        reason: String,
    },
    ReadbackMismatch {
        path: PathBuf,
        reason: String,
    },
    Io {
        path: PathBuf,
        op: &'static str,
        message: String,
    },
}

impl fmt::Display for FsProtectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FsProtectError::DanglingSymlink { path, target } => write!(
                f,
                "{} is a dangling symlink pointing to {} (left unchanged)",
                path.display(),
                target.display()
            ),
            FsProtectError::SymlinkLoop { path } => {
                write!(f, "{} is a symlink loop (left unchanged)", path.display())
            }
            FsProtectError::NotRegularFile { path } => {
                write!(
                    f,
                    "{} exists and is not a regular file (left unchanged)",
                    path.display()
                )
            }
            FsProtectError::UnsafeDirectory { path, reason } => {
                write!(f, "refusing unsafe directory {}: {reason}", path.display())
            }
            FsProtectError::UnsafePermissions { path, reason } => {
                write!(
                    f,
                    "refusing unsafe permissions on {}: {reason}",
                    path.display()
                )
            }
            FsProtectError::ConcurrentModification { path, reason } => write!(
                f,
                "concurrent modification detected for {}: {reason}",
                path.display()
            ),
            FsProtectError::ReadbackMismatch { path, reason } => {
                write!(
                    f,
                    "read-back verification failed for {}: {reason}",
                    path.display()
                )
            }
            FsProtectError::Io { path, op, message } => {
                write!(f, "failed to {op} {}: {message}", path.display())
            }
        }
    }
}

/// Captured pre-modification snapshot of a target configuration file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSnapshot {
    pub logical_path: PathBuf,
    pub real_target: PathBuf,
    pub is_symlink: bool,
    pub raw_link_target: Option<PathBuf>,
    pub existed: bool,
    pub mode: Option<u32>,
    pub orig_bytes: Vec<u8>,
    pub orig_sha256: Option<String>,
}

impl FileSnapshot {
    /// Capture a strictly read-only snapshot of `logical_path` without creating any directories
    /// or touching the filesystem.
    pub fn capture(logical_path: &Path) -> Result<Self, FsProtectError> {
        let resolved = resolve_config_target(logical_path)?;
        if !resolved.existed {
            return Ok(FileSnapshot {
                logical_path: logical_path.to_path_buf(),
                real_target: resolved.real_target,
                is_symlink: resolved.is_symlink,
                raw_link_target: resolved.raw_link_target,
                existed: false,
                mode: None,
                orig_bytes: Vec::new(),
                orig_sha256: None,
            });
        }
        let orig_bytes = fs::read(&resolved.real_target).map_err(|e| FsProtectError::Io {
            path: resolved.real_target.clone(),
            op: "read",
            message: e.to_string(),
        })?;
        let orig_sha256 = Some(sha256_hex(&orig_bytes));
        Ok(FileSnapshot {
            logical_path: logical_path.to_path_buf(),
            real_target: resolved.real_target,
            is_symlink: resolved.is_symlink,
            raw_link_target: resolved.raw_link_target,
            existed: true,
            mode: resolved.mode,
            orig_bytes,
            orig_sha256,
        })
    }

    pub fn orig_utf8(&self) -> Result<&str, String> {
        std::str::from_utf8(&self.orig_bytes).map_err(|e| {
            format!(
                "file is not valid UTF-8 (byte offset {}): {e}",
                e.valid_up_to()
            )
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResolvedTarget {
    real_target: PathBuf,
    is_symlink: bool,
    raw_link_target: Option<PathBuf>,
    existed: bool,
    mode: Option<u32>,
}

#[cfg(unix)]
fn metadata_mode(meta: &fs::Metadata) -> Option<u32> {
    Some(meta.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn metadata_mode(_meta: &fs::Metadata) -> Option<u32> {
    None
}

fn resolve_config_target(logical_path: &Path) -> Result<ResolvedTarget, FsProtectError> {
    let first_meta = match fs::symlink_metadata(logical_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ResolvedTarget {
                real_target: logical_path.to_path_buf(),
                is_symlink: false,
                raw_link_target: None,
                existed: false,
                mode: None,
            });
        }
        Err(e) => {
            return Err(FsProtectError::Io {
                path: logical_path.to_path_buf(),
                op: "stat",
                message: e.to_string(),
            });
        }
    };

    if !first_meta.file_type().is_symlink() {
        if !first_meta.file_type().is_file() {
            return Err(FsProtectError::NotRegularFile {
                path: logical_path.to_path_buf(),
            });
        }
        return Ok(ResolvedTarget {
            real_target: logical_path.to_path_buf(),
            is_symlink: false,
            raw_link_target: None,
            existed: true,
            mode: metadata_mode(&first_meta),
        });
    }

    let first_raw = fs::read_link(logical_path).map_err(|e| FsProtectError::Io {
        path: logical_path.to_path_buf(),
        op: "readlink",
        message: e.to_string(),
    })?;

    let mut cur = logical_path.to_path_buf();
    for _ in 0..MAX_SYMLINK_DEPTH {
        let link_target = fs::read_link(&cur).map_err(|e| FsProtectError::Io {
            path: cur.clone(),
            op: "readlink",
            message: e.to_string(),
        })?;
        let next = if link_target.is_absolute() {
            link_target
        } else {
            cur.parent()
                .map(|p| p.join(&link_target))
                .unwrap_or(link_target)
        };
        match fs::symlink_metadata(&next) {
            Ok(meta) if meta.file_type().is_symlink() => {
                cur = next;
            }
            Ok(meta) if meta.file_type().is_file() => {
                return Ok(ResolvedTarget {
                    real_target: next,
                    is_symlink: true,
                    raw_link_target: Some(first_raw),
                    existed: true,
                    mode: metadata_mode(&meta),
                });
            }
            Ok(_) => {
                return Err(FsProtectError::NotRegularFile { path: next });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(FsProtectError::DanglingSymlink {
                    path: logical_path.to_path_buf(),
                    target: next,
                });
            }
            Err(e) => {
                return Err(FsProtectError::Io {
                    path: next,
                    op: "stat",
                    message: e.to_string(),
                });
            }
        }
    }

    Err(FsProtectError::SymlinkLoop {
        path: logical_path.to_path_buf(),
    })
}

/// Format current UTC time as compact ISO-8601 basic timestamp with nanoseconds:
/// `YYYYMMDDTHHMMSS.nnnnnnnnnZ` (for immutable backup names) and RFC3339 `YYYY-MM-DDTHH:MM:SSZ`.
pub fn now_utc_timestamps() -> (String, String) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let nanos = dur.subsec_nanos();
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    let compact = format!("{year:04}{month:02}{day:02}T{hour:02}{min:02}{sec:02}.{nanos:09}Z");
    let rfc3339 = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z");
    (compact, rfc3339)
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Ensure a private directory exists with mode `0700` (or owner-only DACL on Windows), owned by
/// effective user, and NOT a symlink/reparse point.
pub fn ensure_private_install_dir(path: &Path) -> Result<(), FsProtectError> {
    #[cfg(unix)]
    {
        let uid = effective_uid();
        ensure_private_dir_recursive(path, uid)
    }
    #[cfg(windows)]
    {
        let _ = effective_uid();
        patmat::sys_windows::ensure_private_dir_windows(path).map_err(|e| {
            FsProtectError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: e.message,
            }
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = effective_uid();
        fs::create_dir_all(path).map_err(|err| FsProtectError::Io {
            path: path.to_path_buf(),
            op: "create dir",
            message: err.to_string(),
        })
    }
}

#[cfg(unix)]
fn ensure_private_dir_recursive(path: &Path, uid: u32) -> Result<(), FsProtectError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(FsProtectError::UnsafeDirectory {
                    path: path.to_path_buf(),
                    reason: "directory path is a symlink".to_string(),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(FsProtectError::UnsafeDirectory {
                    path: path.to_path_buf(),
                    reason: "path exists and is not a directory".to_string(),
                });
            }
            if meta.uid() != uid {
                return Err(FsProtectError::UnsafeDirectory {
                    path: path.to_path_buf(),
                    reason: format!("owned by uid {}, expected {uid}", meta.uid()),
                });
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(FsProtectError::UnsafeDirectory {
                    path: path.to_path_buf(),
                    reason: format!("unsafe permissions {mode:04o}; expected 0700"),
                });
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    let mut pb = DirBuilder::new();
                    pb.recursive(true).mode(0o700);
                    pb.create(parent).map_err(|err| FsProtectError::Io {
                        path: parent.to_path_buf(),
                        op: "create parent dir",
                        message: err.to_string(),
                    })?;
                }
            }
            let mut db = DirBuilder::new();
            db.mode(0o700);
            match db.create(path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    ensure_private_dir_recursive(path, uid)
                }
                Err(err) => Err(FsProtectError::Io {
                    path: path.to_path_buf(),
                    op: "create dir",
                    message: err.to_string(),
                }),
            }
        }
        Err(e) => Err(FsProtectError::Io {
            path: path.to_path_buf(),
            op: "stat dir",
            message: e.to_string(),
        }),
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CreatedObjectIdentity {
    dev: u64,
    ino: u64,
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CreatedObjectIdentity(patmat_core::windows_file_identity::WindowsFileIdentity);

#[cfg(not(any(unix, windows)))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CreatedObjectIdentity;

#[derive(Clone, Debug)]
struct CreatedTempFile {
    path: PathBuf,
    identity: CreatedObjectIdentity,
}

impl CreatedTempFile {
    fn remove_if_same_identity(&self) {
        remove_file_if_same_identity(&self.path, self.identity);
    }
}

fn capture_file_handle_identity(
    file: &fs::File,
    path: &Path,
) -> Result<CreatedObjectIdentity, FsProtectError> {
    #[cfg(unix)]
    {
        let meta = file.metadata().map_err(|e| FsProtectError::Io {
            path: path.to_path_buf(),
            op: "fstat created file",
            message: e.to_string(),
        })?;
        Ok(CreatedObjectIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        let inspected = patmat_core::windows_file_identity::inspect_file_handle_identity(file)
            .map_err(|e| FsProtectError::UnsafePermissions {
                path: path.to_path_buf(),
                reason: format!("cannot verify created file identity: {e}"),
            })?;
        Ok(CreatedObjectIdentity(inspected.identity))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, path);
        Ok(CreatedObjectIdentity)
    }
}

fn capture_dir_path_identity(path: &Path) -> Result<CreatedObjectIdentity, FsProtectError> {
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(path).map_err(|e| FsProtectError::Io {
            path: path.to_path_buf(),
            op: "stat created dir",
            message: e.to_string(),
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(FsProtectError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: "created directory path is not a regular directory".to_string(),
            });
        }
        Ok(CreatedObjectIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        let inspected =
            patmat_core::windows_file_identity::inspect_dir_identity(path).map_err(|e| {
                FsProtectError::UnsafeDirectory {
                    path: path.to_path_buf(),
                    reason: format!("cannot verify created directory identity: {e}"),
                }
            })?;
        Ok(CreatedObjectIdentity(inspected.identity))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(CreatedObjectIdentity)
    }
}

fn verify_file_path_identity(
    path: &Path,
    expected: CreatedObjectIdentity,
) -> Result<(), FsProtectError> {
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(path).map_err(|e| FsProtectError::UnsafePermissions {
            path: path.to_path_buf(),
            reason: format!("cannot verify temp file identity: {e}"),
        })?;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.dev() != expected.dev
            || meta.ino() != expected.ino
        {
            return Err(FsProtectError::UnsafePermissions {
                path: path.to_path_buf(),
                reason: "temp file identity changed before write".to_string(),
            });
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        patmat_core::windows_file_identity::verify_regular_file_identity(path, expected.0).map_err(
            |e| FsProtectError::UnsafePermissions {
                path: path.to_path_buf(),
                reason: format!("temp file identity verification failed: {e}"),
            },
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, expected);
        Ok(())
    }
}

fn verify_dir_path_identity(
    path: &Path,
    expected: CreatedObjectIdentity,
) -> Result<(), FsProtectError> {
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(path).map_err(|e| FsProtectError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: format!("cannot verify created directory identity: {e}"),
        })?;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_dir()
            || meta.dev() != expected.dev
            || meta.ino() != expected.ino
        {
            return Err(FsProtectError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: "created directory identity changed during protection".to_string(),
            });
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        patmat_core::windows_file_identity::verify_dir_identity(path, expected.0).map_err(|e| {
            FsProtectError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: format!("created directory identity verification failed: {e}"),
            }
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, expected);
        Ok(())
    }
}

fn remove_file_if_same_identity(path: &Path, expected: CreatedObjectIdentity) {
    #[cfg(unix)]
    {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_symlink()
                && meta.file_type().is_file()
                && meta.dev() == expected.dev
                && meta.ino() == expected.ino
            {
                let _ = fs::remove_file(path);
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = patmat_core::windows_file_identity::remove_regular_file_if_identity_matches(
            path,
            Some(expected.0),
        );
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = expected;
        let _ = fs::remove_file(path);
    }
}

fn remove_empty_dir_if_same_identity(path: &Path, expected: CreatedObjectIdentity) {
    #[cfg(unix)]
    {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_symlink()
                && meta.file_type().is_dir()
                && meta.dev() == expected.dev
                && meta.ino() == expected.ino
            {
                let _ = fs::remove_dir(path);
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = patmat_core::windows_file_identity::remove_empty_dir_if_identity_matches(
            path, expected.0,
        );
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = expected;
        let _ = fs::remove_dir(path);
    }
}

fn default_protect_new_dir(
    path: &Path,
    expected_id: CreatedObjectIdentity,
) -> Result<(), FsProtectError> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
            FsProtectError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: format!("failed to enforce 0700 permissions: {e}"),
            }
        })?;
        verify_dir_path_identity(path, expected_id)?;
        let meta = fs::symlink_metadata(path).map_err(|e| FsProtectError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: format!("cannot verify directory permissions: {e}"),
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(FsProtectError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: format!("unsafe permissions {mode:04o}; expected 0700"),
            });
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        patmat::sys_windows::apply_owner_only_dacl(path).map_err(|e| {
            FsProtectError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: e.message,
            }
        })?;
        patmat::sys_windows::verify_owner_only_path(path, "install").map_err(|e| {
            FsProtectError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: e.message,
            }
        })?;
        verify_dir_path_identity(path, expected_id)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, expected_id);
        Ok(())
    }
}

fn default_protect_empty_file(
    path: &Path,
    expected_id: CreatedObjectIdentity,
    mode: u32,
    is_private: bool,
) -> Result<(), FsProtectError> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| {
            FsProtectError::Io {
                path: path.to_path_buf(),
                op: "chmod temp file",
                message: e.to_string(),
            }
        })?;
        verify_file_path_identity(path, expected_id)?;
        if is_private {
            let meta =
                fs::symlink_metadata(path).map_err(|e| FsProtectError::UnsafePermissions {
                    path: path.to_path_buf(),
                    reason: format!("cannot verify private file permissions: {e}"),
                })?;
            let actual = meta.permissions().mode() & 0o777;
            if (actual & 0o077) != 0 {
                return Err(FsProtectError::UnsafePermissions {
                    path: path.to_path_buf(),
                    reason: format!("unsafe private file permissions {actual:04o}; expected 0600"),
                });
            }
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let _ = mode;
        if is_private {
            patmat::sys_windows::apply_owner_only_dacl(path).map_err(|e| {
                FsProtectError::UnsafePermissions {
                    path: path.to_path_buf(),
                    reason: e.message,
                }
            })?;
            patmat::sys_windows::verify_owner_only_path(path, "install").map_err(|e| {
                FsProtectError::UnsafePermissions {
                    path: path.to_path_buf(),
                    reason: e.message,
                }
            })?;
        }
        verify_file_path_identity(path, expected_id)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, expected_id, mode, is_private);
        Ok(())
    }
}

enum CreateFileAttempt {
    AlreadyExists,
    Created(CreatedTempFile),
}

/// Atomically create a new empty file, capture its kernel identity, apply and verify its
/// permissions / owner-only DACL BEFORE writing a single byte of `bytes`, then write + `sync_all`.
/// On any failure after creation, removes the file strictly when its on-disk identity still matches
/// the newly created object.
fn try_create_and_write_file_with_protector<P>(
    cand: &Path,
    bytes: &[u8],
    mode: u32,
    op_create: &'static str,
    op_write: &'static str,
    protect_empty: &mut P,
) -> Result<CreateFileAttempt, FsProtectError>
where
    P: FnMut(&Path, CreatedObjectIdentity, u32, bool) -> Result<(), FsProtectError>,
{
    let is_private = (mode & 0o077) == 0;
    #[cfg(unix)]
    let open_res = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(cand);
    #[cfg(windows)]
    let open_res = if is_private {
        patmat::sys_windows::create_private_file_new_windows(cand)
    } else {
        const GENERIC_WRITE_AND_READ_ATTRS: u32 = 0x4000_0000 | 0x0000_0080;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE_AND_READ_ATTRS)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(cand)
    };
    #[cfg(not(any(unix, windows)))]
    let open_res = OpenOptions::new().write(true).create_new(true).open(cand);

    let mut file = match open_res {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Ok(CreateFileAttempt::AlreadyExists);
        }
        Err(e) => {
            return Err(FsProtectError::Io {
                path: cand.to_path_buf(),
                op: op_create,
                message: e.to_string(),
            });
        }
    };

    let created_id = capture_file_handle_identity(&file, cand)?;
    if let Err(err) = protect_empty(cand, created_id, mode, is_private) {
        drop(file);
        remove_file_if_same_identity(cand, created_id);
        return Err(err);
    }

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        remove_file_if_same_identity(cand, created_id);
        return Err(FsProtectError::Io {
            path: cand.to_path_buf(),
            op: op_write,
            message: e.to_string(),
        });
    }
    drop(file);

    Ok(CreateFileAttempt::Created(CreatedTempFile {
        path: cand.to_path_buf(),
        identity: created_id,
    }))
}

/// One immutable backup entry created before modifying an existing user file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRecord {
    pub label: String,
    pub logical_path: String,
    pub real_target: String,
    pub backup_path: String,
    pub original_sha256: String,
    pub original_mode: u32,
    pub is_symlink: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_link_target: Option<String>,
    pub created_at: String,
}

/// Lazily-initialized immutable backup session under `<install_state_dir>/backups/install/<run_id>/`.
///
/// Uses `O_CREAT | O_EXCL` (`create_new(true)`) for both the run directory and every backup file so
/// existing backups can NEVER be overwritten or truncated, even across rapid same-second invocations.
pub struct BackupSession {
    install_state_dir: PathBuf,
    run_dir: Option<PathBuf>,
    records: Vec<BackupRecord>,
}

impl BackupSession {
    pub fn new(install_state_dir: PathBuf) -> Self {
        Self {
            install_state_dir,
            run_dir: None,
            records: Vec::new(),
        }
    }

    pub fn run_dir(&self) -> Option<&Path> {
        self.run_dir.as_deref()
    }

    pub fn records(&self) -> &[BackupRecord] {
        &self.records
    }

    fn ensure_run_dir(&mut self) -> Result<PathBuf, FsProtectError> {
        self.ensure_run_dir_with_protector(default_protect_new_dir)
    }

    fn ensure_run_dir_with_protector<P>(
        &mut self,
        mut protect_dir: P,
    ) -> Result<PathBuf, FsProtectError>
    where
        P: FnMut(&Path, CreatedObjectIdentity) -> Result<(), FsProtectError>,
    {
        if let Some(ref d) = self.run_dir {
            return Ok(d.clone());
        }
        ensure_private_install_dir(&self.install_state_dir)?;
        let backups_root = self.install_state_dir.join("backups");
        ensure_private_install_dir(&backups_root)?;
        let install_backups = backups_root.join("install");
        ensure_private_install_dir(&install_backups)?;

        let (ts, _) = now_utc_timestamps();
        let pid = std::process::id();
        for seq in 0..10_000u32 {
            let name = if seq == 0 {
                format!("{ts}-p{pid}")
            } else {
                format!("{ts}-p{pid}-{seq:02}")
            };
            let cand = install_backups.join(name);
            #[cfg(windows)]
            let create_res = patmat::sys_windows::create_private_dir_new_windows(&cand);
            #[cfg(not(windows))]
            let create_res = {
                let mut db = DirBuilder::new();
                #[cfg(unix)]
                db.mode(0o700);
                db.create(&cand)
            };
            match create_res {
                Ok(()) => {
                    let dir_id = capture_dir_path_identity(&cand)?;
                    if let Err(err) = protect_dir(&cand, dir_id) {
                        remove_empty_dir_if_same_identity(&cand, dir_id);
                        return Err(err);
                    }
                    self.run_dir = Some(cand.clone());
                    return Ok(cand);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(FsProtectError::Io {
                        path: cand,
                        op: "create backup run dir",
                        message: e.to_string(),
                    });
                }
            }
        }
        Err(FsProtectError::Io {
            path: install_backups,
            op: "create backup run dir",
            message: "exhausted unique backup directory names".to_string(),
        })
    }

    /// Create a non-overwritable timestamped backup of an existing file snapshot.
    pub fn backup_snapshot(
        &mut self,
        snapshot: &FileSnapshot,
        label: &str,
    ) -> Result<BackupRecord, FsProtectError> {
        self.backup_snapshot_with_protector(snapshot, label, default_protect_empty_file)
    }

    fn backup_snapshot_with_protector<P>(
        &mut self,
        snapshot: &FileSnapshot,
        label: &str,
        mut protect_empty: P,
    ) -> Result<BackupRecord, FsProtectError>
    where
        P: FnMut(&Path, CreatedObjectIdentity, u32, bool) -> Result<(), FsProtectError>,
    {
        if !snapshot.existed {
            return Err(FsProtectError::Io {
                path: snapshot.logical_path.clone(),
                op: "backup",
                message: "cannot back up non-existent file".to_string(),
            });
        }
        let dir = self.ensure_run_dir()?;
        let (ts, rfc3339) = now_utc_timestamps();
        let slug = sanitize_label(label);

        let mut backup_path = None;
        for seq in 0..10_000u32 {
            let fname = if seq == 0 {
                format!("{ts}-{slug}.bak")
            } else {
                format!("{ts}-{slug}-{seq:02}.bak")
            };
            let cand = dir.join(fname);
            match try_create_and_write_file_with_protector(
                &cand,
                &snapshot.orig_bytes,
                0o600,
                "create backup",
                "write backup",
                &mut protect_empty,
            )? {
                CreateFileAttempt::AlreadyExists => continue,
                CreateFileAttempt::Created(created) => {
                    backup_path = Some(created.path);
                    break;
                }
            }
        }

        let backup_path = backup_path.ok_or_else(|| FsProtectError::Io {
            path: dir.clone(),
            op: "create backup",
            message: "exhausted unique backup file names".to_string(),
        })?;

        let record = BackupRecord {
            label: label.to_string(),
            logical_path: snapshot.logical_path.to_string_lossy().into_owned(),
            real_target: snapshot.real_target.to_string_lossy().into_owned(),
            backup_path: backup_path.to_string_lossy().into_owned(),
            original_sha256: snapshot.orig_sha256.clone().unwrap_or_default(),
            original_mode: snapshot.mode.unwrap_or(0o644),
            is_symlink: snapshot.is_symlink,
            raw_link_target: snapshot
                .raw_link_target
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            created_at: rfc3339,
        };
        self.records.push(record.clone());
        self.write_index_file()?;
        Ok(record)
    }

    fn write_index_file(&self) -> Result<(), FsProtectError> {
        let Some(ref dir) = self.run_dir else {
            return Ok(());
        };
        let index_path = dir.join("backup-index.json");
        let mut bytes =
            serde_json::to_vec_pretty(&self.records).map_err(|e| FsProtectError::Io {
                path: index_path.clone(),
                op: "serialize backup index",
                message: e.to_string(),
            })?;
        bytes.push(b'\n');
        atomic_write_private_file(&index_path, &bytes, 0o600)
    }
}

fn sanitize_label(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "file".to_string()
    } else {
        out
    }
}

/// Write a private file (e.g. manifest or index) atomically inside its parent directory with
/// explicit `mode` (e.g. `0600`), refusing symlinks/reparse points.
pub fn atomic_write_private_file(
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), FsProtectError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        #[cfg(windows)]
        let is_link = meta.file_type().is_symlink()
            || patmat::sys_windows::is_reparse_point(path).unwrap_or(true);
        #[cfg(not(windows))]
        let is_link = meta.file_type().is_symlink();
        if is_link {
            return Err(FsProtectError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: "refusing to overwrite symlinked private state file".to_string(),
            });
        }
    }
    let parent = path.parent().ok_or_else(|| FsProtectError::Io {
        path: path.to_path_buf(),
        op: "resolve parent",
        message: "path has no parent directory".to_string(),
    })?;
    let tmp = create_unique_tmp_file(parent, bytes, mode)?;
    if let Err(e) = fs::rename(&tmp.path, path) {
        tmp.remove_if_same_identity();
        return Err(FsProtectError::Io {
            path: path.to_path_buf(),
            op: "rename",
            message: e.to_string(),
        });
    }
    Ok(())
}

fn create_unique_tmp_file(
    parent: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<CreatedTempFile, FsProtectError> {
    create_unique_tmp_file_with_protector(parent, bytes, mode, default_protect_empty_file)
}

fn create_unique_tmp_file_with_protector<P>(
    parent: &Path,
    bytes: &[u8],
    mode: u32,
    mut protect_empty: P,
) -> Result<CreatedTempFile, FsProtectError>
where
    P: FnMut(&Path, CreatedObjectIdentity, u32, bool) -> Result<(), FsProtectError>,
{
    let pid = std::process::id();
    for _ in 0..1024 {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let cand = parent.join(format!(".patmat-tmp-{pid}-{n}"));
        match try_create_and_write_file_with_protector(
            &cand,
            bytes,
            mode,
            "create temp file",
            "write temp file",
            &mut protect_empty,
        )? {
            CreateFileAttempt::AlreadyExists => continue,
            CreateFileAttempt::Created(created) => return Ok(created),
        }
    }
    Err(FsProtectError::Io {
        path: parent.to_path_buf(),
        op: "create temp file",
        message: "exhausted unique temp file names".to_string(),
    })
}

/// Verification result returned after a successful atomic write & read-back check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteVerification {
    pub real_target: PathBuf,
    pub new_sha256: String,
    pub mode: u32,
    pub preserved_symlink: bool,
}

/// Verify that `snapshot` has NOT been modified concurrently since it was captured.
pub fn verify_no_concurrent_change(snapshot: &FileSnapshot) -> Result<(), FsProtectError> {
    let current = resolve_config_target(&snapshot.logical_path)?;
    if !snapshot.existed {
        if current.existed {
            return Err(FsProtectError::ConcurrentModification {
                path: snapshot.logical_path.clone(),
                reason: "file was created concurrently after planning".to_string(),
            });
        }
        return Ok(());
    }
    if !current.existed {
        return Err(FsProtectError::ConcurrentModification {
            path: snapshot.logical_path.clone(),
            reason: "file was removed concurrently after planning".to_string(),
        });
    }
    if current.is_symlink != snapshot.is_symlink
        || current.raw_link_target != snapshot.raw_link_target
        || current.real_target != snapshot.real_target
    {
        return Err(FsProtectError::ConcurrentModification {
            path: snapshot.logical_path.clone(),
            reason: "symlink or target path changed concurrently after planning".to_string(),
        });
    }
    let cur_bytes = fs::read(&current.real_target).map_err(|e| FsProtectError::Io {
        path: current.real_target.clone(),
        op: "re-read for concurrency check",
        message: e.to_string(),
    })?;
    let cur_sha = sha256_hex(&cur_bytes);
    if snapshot.orig_sha256.as_deref() != Some(cur_sha.as_str()) {
        return Err(FsProtectError::ConcurrentModification {
            path: snapshot.logical_path.clone(),
            reason: format!(
                "file content changed concurrently (expected sha256 {}, found {cur_sha})",
                snapshot.orig_sha256.as_deref().unwrap_or("none")
            ),
        });
    }
    Ok(())
}

/// Atomically write `new_bytes` to `snapshot.real_target` (preserving symlinks and original
/// permissions), checking for concurrent modification before write and performing full read-back
/// + content validation after write.
pub fn atomic_write_verified<F>(
    snapshot: &FileSnapshot,
    new_bytes: &[u8],
    create_mode: u32,
    validate_readback: F,
) -> Result<WriteVerification, FsProtectError>
where
    F: FnOnce(&[u8]) -> Result<(), String>,
{
    atomic_write_verified_with_protector(
        snapshot,
        new_bytes,
        create_mode,
        validate_readback,
        default_protect_empty_file,
    )
}

fn atomic_write_verified_with_protector<F, P>(
    snapshot: &FileSnapshot,
    new_bytes: &[u8],
    create_mode: u32,
    validate_readback: F,
    protect_empty: P,
) -> Result<WriteVerification, FsProtectError>
where
    F: FnOnce(&[u8]) -> Result<(), String>,
    P: FnMut(&Path, CreatedObjectIdentity, u32, bool) -> Result<(), FsProtectError>,
{
    verify_no_concurrent_change(snapshot)?;

    let target_mode = snapshot.mode.unwrap_or(create_mode) & 0o777;
    let parent = snapshot
        .real_target
        .parent()
        .ok_or_else(|| FsProtectError::Io {
            path: snapshot.real_target.clone(),
            op: "resolve parent",
            message: "target path has no parent directory".to_string(),
        })?;
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|e| FsProtectError::Io {
            path: parent.to_path_buf(),
            op: "create parent dir",
            message: e.to_string(),
        })?;
    }

    let tmp = create_unique_tmp_file_with_protector(parent, new_bytes, target_mode, protect_empty)?;

    // Second concurrency check right before atomic rename to keep the TOCTOU window minimal.
    if let Err(e) = verify_no_concurrent_change(snapshot) {
        tmp.remove_if_same_identity();
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp.path, &snapshot.real_target) {
        tmp.remove_if_same_identity();
        return Err(FsProtectError::Io {
            path: snapshot.real_target.clone(),
            op: "atomic rename",
            message: e.to_string(),
        });
    }

    // Read-back verification through the logical path (confirms symlink intact + exact bytes + mode + valid syntax).
    let after = resolve_config_target(&snapshot.logical_path)?;
    if after.is_symlink != snapshot.is_symlink || after.raw_link_target != snapshot.raw_link_target
    {
        return Err(FsProtectError::ReadbackMismatch {
            path: snapshot.logical_path.clone(),
            reason: "symlink preservation check failed after atomic write".to_string(),
        });
    }
    let readback = fs::read(&snapshot.logical_path).map_err(|e| FsProtectError::Io {
        path: snapshot.logical_path.clone(),
        op: "read back",
        message: e.to_string(),
    })?;
    let expected_sha = sha256_hex(new_bytes);
    let actual_sha = sha256_hex(&readback);
    if readback != new_bytes || actual_sha != expected_sha {
        return Err(FsProtectError::ReadbackMismatch {
            path: snapshot.logical_path.clone(),
            reason: format!(
                "read-back digest mismatch (expected {expected_sha}, got {actual_sha})"
            ),
        });
    }
    #[cfg(unix)]
    let actual_mode = after.mode.unwrap_or(0) & 0o777;
    #[cfg(not(unix))]
    let actual_mode = after.mode.unwrap_or(target_mode) & 0o777;
    #[cfg(unix)]
    if actual_mode != target_mode {
        return Err(FsProtectError::ReadbackMismatch {
            path: snapshot.logical_path.clone(),
            reason: format!(
                "permissions mismatch after write (expected {target_mode:04o}, got {actual_mode:04o})"
            ),
        });
    }
    if let Err(reason) = validate_readback(&readback) {
        return Err(FsProtectError::ReadbackMismatch {
            path: snapshot.logical_path.clone(),
            reason: format!("post-write validation failed: {reason}"),
        });
    }

    Ok(WriteVerification {
        real_target: snapshot.real_target.clone(),
        new_sha256: actual_sha,
        mode: actual_mode,
        preserved_symlink: snapshot.is_symlink,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn atomic_write_preserves_symlink_target_permissions_and_verifies_readback() {
        let dir = TempDir::new().unwrap();
        let dotfiles = dir.path().join("dotfiles");
        let cfg_dir = dir.path().join(".gemini/antigravity-cli");
        fs::create_dir_all(&dotfiles).unwrap();
        fs::create_dir_all(&cfg_dir).unwrap();

        let real = dotfiles.join("settings.json");
        fs::write(&real, "{\"keep\":true}\n").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();

        let link = cfg_dir.join("settings.json");
        symlink(&real, &link).unwrap();

        let snap = FileSnapshot::capture(&link).unwrap();
        assert!(snap.is_symlink);
        assert_eq!(snap.real_target, real);
        assert_eq!(snap.mode, Some(0o600));

        let updated = b"{\"keep\":true,\"added\":1}\n";
        let res = atomic_write_verified(&snap, updated, 0o644, |bytes| {
            serde_json::from_slice::<serde_json::Value>(bytes)
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .unwrap();

        assert!(res.preserved_symlink);
        assert_eq!(res.mode, 0o600);
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_link(&link).unwrap(), real);
        assert_eq!(fs::read(&real).unwrap(), updated);
        assert_eq!(
            fs::metadata(&real).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn pre_write_check_rejects_concurrent_modification_and_preserves_new_edit() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("config.toml");
        fs::write(&target, "model = \"o3\"\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();

        let snap = FileSnapshot::capture(&target).unwrap();

        // Simulate another process editing the file between planning and atomic write.
        let concurrent_edit = b"model = \"o4-mini\"\n# user concurrent edit\n";
        fs::write(&target, concurrent_edit).unwrap();

        let err = atomic_write_verified(&snap, b"model = \"stale\"\n", 0o644, |_| Ok(()))
            .expect_err("must detect concurrent modification");
        assert!(
            matches!(err, FsProtectError::ConcurrentModification { .. }),
            "unexpected error: {err:?}"
        );
        // User's concurrent edit must remain completely untouched, with zero leftover temp files!
        assert_eq!(fs::read(&target).unwrap(), concurrent_edit);
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".patmat-tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[test]
    fn immutable_backups_never_overwrite_and_enforce_private_permissions() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        let target = dir.path().join("CLAUDE.md");

        fs::write(&target, "version 1\n").unwrap();
        let snap1 = FileSnapshot::capture(&target).unwrap();

        let mut sess1 = BackupSession::new(state_dir.clone());
        let rec1 = sess1.backup_snapshot(&snap1, "claude-CLAUDE.md").unwrap();
        assert_eq!(fs::read(&rec1.backup_path).unwrap(), b"version 1\n");
        assert_eq!(
            fs::metadata(&rec1.backup_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(sess1.run_dir().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // Second rapid backup in the same session AND a second session never overwrite rec1.
        fs::write(&target, "version 2\n").unwrap();
        let snap2 = FileSnapshot::capture(&target).unwrap();
        let rec2 = sess1.backup_snapshot(&snap2, "claude-CLAUDE.md").unwrap();
        assert_ne!(rec1.backup_path, rec2.backup_path);
        assert_eq!(fs::read(&rec1.backup_path).unwrap(), b"version 1\n");
        assert_eq!(fs::read(&rec2.backup_path).unwrap(), b"version 2\n");

        let mut sess2 = BackupSession::new(state_dir);
        let rec3 = sess2.backup_snapshot(&snap2, "claude-CLAUDE.md").unwrap();
        assert_ne!(sess1.run_dir(), sess2.run_dir());
        assert_ne!(rec2.backup_path, rec3.backup_path);
        assert_eq!(fs::read(&rec1.backup_path).unwrap(), b"version 1\n");
    }

    #[test]
    fn dangling_symlink_and_symlink_loop_are_detected_safely() {
        let dir = TempDir::new().unwrap();
        let dangling = dir.path().join("dangling.json");
        symlink(dir.path().join("missing.json"), &dangling).unwrap();
        let err = FileSnapshot::capture(&dangling).unwrap_err();
        assert!(matches!(err, FsProtectError::DanglingSymlink { .. }));

        let loop_a = dir.path().join("loop_a");
        let loop_b = dir.path().join("loop_b");
        symlink(&loop_b, &loop_a).unwrap();
        symlink(&loop_a, &loop_b).unwrap();
        let err_loop = FileSnapshot::capture(&loop_a).unwrap_err();
        assert!(matches!(err_loop, FsProtectError::SymlinkLoop { .. }));
    }
}

#[cfg(test)]
mod fail_closed_protection_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn atomic_write_protects_empty_temp_before_writing_and_leaves_original_unchanged_on_failure() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("claude_desktop_config.json");
        let original = b"{\"original\":true}\n";
        fs::write(&target, original).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let snap = FileSnapshot::capture(&target).unwrap();

        let mut saw_empty_before_write = false;
        let mut observed_private = false;
        let sensitive = b"{\"secret\":\"must-never-hit-disk-before-dacl\"}\n";
        let err = atomic_write_verified_with_protector(
            &snap,
            sensitive,
            0o600,
            |_| Ok(()),
            |cand, _id, _mode, is_private| {
                saw_empty_before_write = fs::read(cand).unwrap().is_empty();
                observed_private = is_private;
                Err(FsProtectError::UnsafePermissions {
                    path: cand.to_path_buf(),
                    reason: "injected owner-only DACL failure".to_string(),
                })
            },
        )
        .expect_err("DACL/permission failure must fail closed");

        assert!(
            saw_empty_before_write,
            "temp file MUST be empty when DACL protection runs"
        );
        assert!(
            observed_private,
            "0600 target must trigger private protection"
        );
        assert!(matches!(err, FsProtectError::UnsafePermissions { .. }));
        assert_eq!(
            fs::read(&target).unwrap(),
            original,
            "original config must remain unchanged on protection failure"
        );
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".patmat-tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "failed empty temp file must be cleaned up: {leftovers:?}"
        );
    }

    #[test]
    fn protection_failure_refuses_to_unlink_swapped_temp_file() {
        let dir = TempDir::new().unwrap();
        let moved = dir.path().join("moved-original-tmp");
        let mut swapped_path = None;

        let err = create_unique_tmp_file_with_protector(
            dir.path(),
            b"SENSITIVE_PAYLOAD\n",
            0o600,
            |cand, _id, _mode, is_private| {
                assert!(is_private);
                assert!(
                    fs::read(cand).unwrap().is_empty(),
                    "must not write payload before protection completes"
                );
                // Move our empty temp aside (keeping its identity alive) and plant a distinct file.
                fs::rename(cand, &moved).unwrap();
                fs::write(cand, b"VICTIM_DO_NOT_DELETE").unwrap();
                swapped_path = Some(cand.to_path_buf());
                Err(FsProtectError::UnsafePermissions {
                    path: cand.to_path_buf(),
                    reason: "injected DACL failure after swap".to_string(),
                })
            },
        )
        .expect_err("injected protection failure must propagate");

        assert!(matches!(err, FsProtectError::UnsafePermissions { .. }));
        let swapped = swapped_path.expect("protector must have run");
        assert_eq!(
            fs::read(&swapped).unwrap(),
            b"VICTIM_DO_NOT_DELETE",
            "cleanup MUST refuse to delete a file whose identity differs from the created temp"
        );
        assert!(
            fs::read(&moved).unwrap().is_empty(),
            "original created temp file must remain empty (zero sensitive bytes written)"
        );
    }

    #[test]
    fn backup_run_dir_and_backup_file_protection_failures_fail_closed_and_preserve_swapped_objects()
    {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        let target = dir.path().join("config.json");
        fs::write(&target, b"{\"keep\":1}\n").unwrap();
        let snap = FileSnapshot::capture(&target).unwrap();

        // 1. Run-dir protection failure cleans up empty run dir and propagates UnsafeDirectory.
        let mut sess_dir_fail = BackupSession::new(state_dir.clone());
        let mut created_run_dir = None;
        let dir_err = sess_dir_fail
            .ensure_run_dir_with_protector(|cand, _id| {
                created_run_dir = Some(cand.to_path_buf());
                Err(FsProtectError::UnsafeDirectory {
                    path: cand.to_path_buf(),
                    reason: "injected dir DACL failure".to_string(),
                })
            })
            .expect_err("run dir DACL failure must fail closed");
        assert!(matches!(dir_err, FsProtectError::UnsafeDirectory { .. }));
        assert!(sess_dir_fail.run_dir().is_none());
        assert!(
            !created_run_dir.unwrap().exists(),
            "same-identity empty run dir must be cleaned up on failure"
        );

        // 2. Run-dir protection failure after swap refuses to delete the swapped-in directory.
        let mut sess_dir_swap = BackupSession::new(state_dir.clone());
        let moved_dir = dir.path().join("moved-run-dir");
        let mut swapped_dir = None;
        let swap_err = sess_dir_swap
            .ensure_run_dir_with_protector(|cand, _id| {
                fs::rename(cand, &moved_dir).unwrap();
                fs::create_dir(cand).unwrap();
                swapped_dir = Some(cand.to_path_buf());
                Err(FsProtectError::UnsafeDirectory {
                    path: cand.to_path_buf(),
                    reason: "injected dir DACL failure after swap".to_string(),
                })
            })
            .expect_err("run dir DACL failure must fail closed");
        assert!(matches!(swap_err, FsProtectError::UnsafeDirectory { .. }));
        assert!(
            swapped_dir.unwrap().is_dir(),
            "cleanup must NOT remove a swapped directory with a different identity"
        );

        // 3. Backup file protection failure happens while file is empty and propagates error.
        let mut sess_bak_fail = BackupSession::new(state_dir);
        let mut bak_path = None;
        let bak_err = sess_bak_fail
            .backup_snapshot_with_protector(&snap, "secret-cfg", |cand, _id, _mode, is_private| {
                assert!(is_private);
                assert!(
                    fs::read(cand).unwrap().is_empty(),
                    "backup content must NOT be written before DACL protection succeeds"
                );
                bak_path = Some(cand.to_path_buf());
                Err(FsProtectError::UnsafePermissions {
                    path: cand.to_path_buf(),
                    reason: "injected backup DACL failure".to_string(),
                })
            })
            .expect_err("backup DACL failure must fail closed");
        assert!(matches!(bak_err, FsProtectError::UnsafePermissions { .. }));
        assert!(sess_bak_fail.records().is_empty());
        assert!(!bak_path.unwrap().exists());
        assert_eq!(fs::read(&target).unwrap(), b"{\"keep\":1}\n");
    }
}

#[cfg(all(test, windows))]
mod windows_dacl_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn windows_backup_and_private_atomic_writes_enforce_verified_owner_only_dacl() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        let target = dir.path().join("claude_desktop_config.json");
        fs::write(&target, b"{\"v\":1}\n").unwrap();

        let snap = FileSnapshot::capture(&target).unwrap();
        let mut session = BackupSession::new(state_dir.clone());
        let rec = session
            .backup_snapshot(&snap, "claude-desktop")
            .expect("backup with owner-only DACL must succeed");

        let run_dir = session.run_dir().expect("run dir recorded");
        patmat::sys_windows::verify_owner_only_path(run_dir, "install")
            .expect("backup run dir must have verified owner-only DACL");
        patmat::sys_windows::verify_owner_only_path(Path::new(&rec.backup_path), "install")
            .expect("backup file must have verified owner-only DACL");
        patmat::sys_windows::verify_owner_only_path(&run_dir.join("backup-index.json"), "install")
            .expect("backup index must have verified owner-only DACL");
        assert_eq!(fs::read(&rec.backup_path).unwrap(), b"{\"v\":1}\n");

        let private_cfg = state_dir.join("manifest.json");
        atomic_write_private_file(&private_cfg, b"{\"ok\":true}\n", 0o600).unwrap();
        patmat::sys_windows::verify_owner_only_path(&private_cfg, "install")
            .expect("atomic private file must have verified owner-only DACL");

        let updated = b"{\"v\":2}\n";
        let verified = atomic_write_verified(&snap, updated, 0o600, |bytes| {
            serde_json::from_slice::<serde_json::Value>(bytes)
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .unwrap();
        assert_eq!(fs::read(&verified.real_target).unwrap(), updated);
        patmat::sys_windows::verify_owner_only_path(&verified.real_target, "install")
            .expect("private atomic_write_verified target must have verified owner-only DACL");
    }
}
