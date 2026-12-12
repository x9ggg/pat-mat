//! Private state/runtime path resolution, permission checks, symlink rejection, and
//! feature-gated `test-support` overrides (rulings Q6).

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use patmat_core::error::{ErrorCode, PatmatError};

/// Maximum Darwin `sun_path` encoded byte length before the terminating NUL (rulings Q6).
pub const MAX_SUN_PATH_BYTES: usize = 103;

/// Resolved private locations for one user's patmat daemon and clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimePaths {
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub socket_path: PathBuf,
    pub daemon_lock: PathBuf,
    pub spawn_lock: PathBuf,
    pub log_dir: PathBuf,
    pub backups_dir: PathBuf,
    pub test_mode: bool,
    pub uid: u32,
}

impl RuntimePaths {
    /// Resolve production paths, or isolated test paths ONLY when compiled with the `test-support`
    /// feature and `PATMAT_TEST_MODE=1` is set (rulings Q6).
    pub fn resolve() -> Result<Self, PatmatError> {
        let uid = effective_uid();
        let prod_state = production_state_dir(uid)?;
        let prod_runtime = PathBuf::from(format!("/private/tmp/patmat-{uid}"));

        #[cfg(feature = "test-support")]
        if std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1") {
            let state_raw = std::env::var("PATMAT_STATE_DIR").map_err(|_| {
                PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "PATMAT_TEST_MODE=1 requires PATMAT_STATE_DIR",
                )
            })?;
            let sock_raw = std::env::var("PATMAT_SOCKET").map_err(|_| {
                PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "PATMAT_TEST_MODE=1 requires PATMAT_SOCKET",
                )
            })?;
            let state_dir = normalize_tmp_path(Path::new(&state_raw));
            let socket_path = normalize_tmp_path(Path::new(&sock_raw));
            if !state_dir.is_absolute() || !socket_path.is_absolute() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "PATMAT_STATE_DIR and PATMAT_SOCKET must be absolute paths",
                ));
            }
            // Refuse production paths in test mode (rulings Q6).
            if state_dir == prod_state
                || socket_path.starts_with(&prod_runtime)
                || socket_path == prod_runtime.join("patmatd.sock")
            {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "PATMAT_TEST_MODE=1 refuses production state or socket paths",
                ));
            }
            validate_sun_path(&socket_path)?;
            let runtime_dir = socket_path
                .parent()
                .ok_or_else(|| {
                    PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "PATMAT_SOCKET has no parent dir",
                    )
                })?
                .to_path_buf();
            return Ok(RuntimePaths {
                daemon_lock: state_dir.join("daemon.lock"),
                spawn_lock: state_dir.join("spawn.lock"),
                log_dir: state_dir.join("logs"),
                backups_dir: state_dir.join("backups"),
                state_dir,
                runtime_dir,
                socket_path,
                test_mode: true,
                uid,
            });
        }

        let socket_path = prod_runtime.join("patmatd.sock");
        validate_sun_path(&socket_path)?;
        Ok(RuntimePaths {
            daemon_lock: prod_state.join("daemon.lock"),
            spawn_lock: prod_state.join("spawn.lock"),
            log_dir: prod_state.join("logs"),
            backups_dir: prod_state.join("backups"),
            state_dir: prod_state,
            runtime_dir: prod_runtime,
            socket_path,
            test_mode: false,
            uid,
        })
    }

    /// Create and verify `state_dir`, `logs`, `backups`, and `runtime_dir` with mode `0700` and
    /// same-UID ownership, rejecting symlinks or foreign-owned directories (rulings Q6).
    pub fn ensure_private_dirs(&self) -> Result<(), PatmatError> {
        ensure_private_dir(&self.state_dir, self.uid)?;
        ensure_private_dir(&self.log_dir, self.uid)?;
        ensure_private_dir(&self.backups_dir, self.uid)?;
        ensure_private_dir(&self.runtime_dir, self.uid)?;
        Ok(())
    }

    /// Verify an existing socket path is not a symlink and belongs to our effective UID.
    pub fn verify_socket_path_safe(&self) -> Result<(), PatmatError> {
        ensure_private_dir(&self.runtime_dir, self.uid)?;
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path) {
            if meta.file_type().is_symlink() {
                return Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!(
                        "refusing symlinked socket path {}",
                        self.socket_path.display()
                    ),
                )
                .with_stage("daemon"));
            }
            if meta.uid() != self.uid {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "socket {} is owned by uid {}, expected {}",
                        self.socket_path.display(),
                        meta.uid(),
                        self.uid
                    ),
                )
                .with_stage("daemon"));
            }
        }
        Ok(())
    }
}

pub fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Apply `umask 0077` for the daemon process (rulings Q6).
pub fn set_private_umask() {
    unsafe {
        libc::umask(0o077);
    }
}

/// Open a permanent lock file with `O_NOFOLLOW`, mode `0600`, verifying regular-file type and UID.
pub fn open_private_lock_file(path: &Path, uid: u32) -> Result<File, PatmatError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("refusing symlinked lock file {}", path.display()),
            )
            .with_stage("daemon"));
        }
        if !meta.file_type().is_file() {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("lock path {} is not a regular file", path.display()),
            )
            .with_stage("daemon"));
        }
        if meta.uid() != uid {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("lock file {} is owned by another user", path.display()),
            )
            .with_stage("daemon"));
        }
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to open lock file {}: {e}", path.display()),
            )
            .with_stage("daemon")
        })?;

    let meta = file.metadata().map_err(|e| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("cannot stat lock file {}: {e}", path.display()),
        )
        .with_stage("daemon")
    })?;
    if !meta.file_type().is_file() || meta.uid() != uid {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("lock file {} failed ownership/type check", path.display()),
        )
        .with_stage("daemon"));
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(file)
}

/// Ensure a directory exists, is not a symlink, is owned by `uid`, and has mode `0700`.
pub fn ensure_private_dir(path: &Path, uid: u32) -> Result<(), PatmatError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("refusing symlinked directory {}", path.display()),
                )
                .with_stage("daemon"));
            }
            if !meta.file_type().is_dir() {
                return Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("path {} exists and is not a directory", path.display()),
                )
                .with_stage("daemon"));
            }
            if meta.uid() != uid {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "directory {} is owned by uid {}, expected {}",
                        path.display(),
                        meta.uid(),
                        uid
                    ),
                )
                .with_stage("daemon"));
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                // Reject unsafe group/world permissions instead of silently trusting them (rulings Q6).
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "directory {} has unsafe permissions {:04o}; expected 0700",
                        path.display(),
                        mode
                    ),
                )
                .with_stage("daemon")
                .with_next_step(format!("Run chmod 0700 \"{}\".", path.display())));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if !parent.exists() {
                    fs::create_dir_all(parent).map_err(|err| {
                        PatmatError::new(
                            ErrorCode::DaemonUnavailable,
                            format!("failed to create parent {}: {err}", parent.display()),
                        )
                        .with_stage("daemon")
                    })?;
                }
            }
            match fs::create_dir(path) {
                Ok(()) => {
                    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(
                        |err| {
                            PatmatError::new(
                                ErrorCode::DaemonUnavailable,
                                format!("failed to chmod 0700 {}: {err}", path.display()),
                            )
                            .with_stage("daemon")
                        },
                    )?;
                    Ok(())
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Concurrent directory creation race -> re-verify ownership & mode.
                    ensure_private_dir(path, uid)
                }
                Err(err) => Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("failed to create {}: {err}", path.display()),
                )
                .with_stage("daemon")),
            }
        }
        Err(e) => Err(PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("cannot inspect {}: {e}", path.display()),
        )
        .with_stage("daemon")),
    }
}

pub fn validate_sun_path(path: &Path) -> Result<(), PatmatError> {
    let bytes = OsStr::as_bytes(path.as_os_str()).len();
    if bytes > MAX_SUN_PATH_BYTES {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "socket path {} is {bytes} bytes, exceeding the {MAX_SUN_PATH_BYTES}-byte limit",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Normalize `/tmp` -> `/private/tmp` on macOS (rulings Q6).
#[allow(dead_code)] // Used by test-support feature and unit tests.
pub fn normalize_tmp_path(path: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Ok(rest) = path.strip_prefix("/tmp") {
            return Path::new("/private/tmp").join(rest);
        }
    }
    path.to_path_buf()
}

/// Resolve production `~/.local/state/patmat` from the effective UID's passwd entry (falling back
/// to `$HOME` only if passwd lookup is unavailable).
fn production_state_dir(uid: u32) -> Result<PathBuf, PatmatError> {
    if let Some(home) = effective_user_home(uid) {
        return Ok(home.join(".local/state/patmat"));
    }
    let home = std::env::var("HOME").map_err(|_| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            "cannot resolve effective user home directory",
        )
    })?;
    Ok(PathBuf::from(home).join(".local/state/patmat"))
}

fn effective_user_home(uid: u32) -> Option<PathBuf> {
    unsafe {
        let pw = libc::getpwuid(uid as libc::uid_t);
        if pw.is_null() || (*pw).pw_dir.is_null() {
            return None;
        }
        let cstr = std::ffi::CStr::from_ptr((*pw).pw_dir);
        let bytes = cstr.to_bytes();
        if bytes.is_empty() {
            return None;
        }
        Some(PathBuf::from(OsStr::from_bytes(bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn rejects_symlink_and_unsafe_permissions_and_long_sun_path() {
        let dir = TempDir::new().unwrap();
        let uid = effective_uid();

        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        ensure_private_dir(&real, uid).unwrap();

        let link = dir.path().join("link");
        symlink(&real, &link).unwrap();
        assert_eq!(
            ensure_private_dir(&link, uid).unwrap_err().code,
            ErrorCode::DaemonUnavailable
        );

        let open_dir = dir.path().join("open");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            ensure_private_dir(&open_dir, uid).unwrap_err().code,
            ErrorCode::AuthDenied
        );

        let long_path = PathBuf::from(format!("/private/tmp/{}/d.sock", "a".repeat(100)));
        assert_eq!(
            validate_sun_path(&long_path).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn normalizes_tmp_on_macos() {
        let p = normalize_tmp_path(Path::new("/tmp/pmtest-1/d.sock"));
        #[cfg(target_os = "macos")]
        assert_eq!(p, PathBuf::from("/private/tmp/pmtest-1/d.sock"));
        #[cfg(not(target_os = "macos"))]
        assert_eq!(p, PathBuf::from("/tmp/pmtest-1/d.sock"));
    }
}
