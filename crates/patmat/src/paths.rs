//! Private state/runtime path resolution, permission checks, symlink rejection, and
//! feature-gated `test-support` overrides (rulings Q6).

use std::ffi::OsStr;
#[cfg(unix)]
use std::fs::{self, DirBuilder, File, OpenOptions};
#[cfg(not(unix))]
use std::fs::{self, File};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use patmat_core::config::CONFIG_FILE_NAME;
use patmat_core::error::{ErrorCode, ErrorRecovery, PatmatError};

/// Maximum size accepted when reading `~/.config/patmat/config.toml` (1 MiB).
pub const MAX_CONFIG_FILE_BYTES: u64 = 1_048_576;

/// Maximum Darwin `sun_path` encoded byte length before the terminating NUL (rulings Q6).
pub const MAX_SUN_PATH_BYTES: usize = 103;

/// Structured internal classification for private directory, socket, and lock-file verification
/// (FIX-17.4). Preserves raw `std::io::Error` for genuine OS access restrictions while segregating
/// integrity/security rejections (symlinks, reparse points, wrong type, wrong owner, unsafe
/// permissions/DACL) so callers never match error message substrings to decide relay fallback.
#[derive(Debug)]
pub(crate) enum PrivatePathCheckError {
    OsIo {
        io: std::io::Error,
        error: PatmatError,
    },
    Integrity(PatmatError),
}

impl PrivatePathCheckError {
    pub(crate) fn into_patmat_error(self) -> PatmatError {
        match self {
            PrivatePathCheckError::OsIo { error, .. } | PrivatePathCheckError::Integrity(error) => {
                error
            }
        }
    }
}

/// Resolved user configuration locations (`~/.config/patmat/config.toml` in production, strictly
/// isolated from `~/.local/state/patmat/` and isolated under `PATMAT_CONFIG_DIR` or sandbox
/// `state_dir/config` in `test-support` `PATMAT_TEST_MODE=1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigPaths {
    pub config_dir: PathBuf,
    pub config_path: PathBuf,
    pub test_mode: bool,
    pub uid: u32,
}

impl ConfigPaths {
    /// Resolve user config paths, enforcing `PATMAT_TEST_MODE=1` isolation so tests NEVER read
    /// the real `~/.config/patmat/config.toml`.
    pub fn resolve() -> Result<Self, PatmatError> {
        let uid = effective_uid();
        let prod_config = production_config_dir(uid)?;

        #[cfg(feature = "test-support")]
        if std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1") {
            let prod_state = production_state_dir(uid)?;
            let config_dir = if let Ok(raw) = std::env::var("PATMAT_CONFIG_DIR") {
                if raw.is_empty() {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "PATMAT_CONFIG_DIR must not be empty when set under PATMAT_TEST_MODE=1",
                    ));
                }
                validate_test_config_dir(Path::new(&raw), &prod_config, &prod_state)?
            } else if let Ok(state_raw) = std::env::var("PATMAT_STATE_DIR") {
                let state_dir = normalize_tmp_path(Path::new(&state_raw));
                let canon_state =
                    fs::canonicalize(&state_dir).unwrap_or_else(|_| state_dir.clone());
                let canon_prod_state =
                    fs::canonicalize(&prod_state).unwrap_or_else(|_| prod_state.clone());
                if !state_dir.is_absolute()
                    || state_dir == prod_state
                    || state_dir.starts_with(&prod_state)
                    || canon_state == canon_prod_state
                    || canon_state.starts_with(&canon_prod_state)
                {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "PATMAT_TEST_MODE=1 requires an isolated absolute PATMAT_STATE_DIR or PATMAT_CONFIG_DIR",
                    ));
                }
                state_dir.join("config")
            } else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "PATMAT_TEST_MODE=1 requires PATMAT_CONFIG_DIR or PATMAT_STATE_DIR",
                ));
            };
            return Ok(ConfigPaths {
                config_path: config_dir.join(CONFIG_FILE_NAME),
                config_dir,
                test_mode: true,
                uid,
            });
        }

        Ok(ConfigPaths {
            config_path: prod_config.join(CONFIG_FILE_NAME),
            config_dir: prod_config,
            test_mode: false,
            uid,
        })
    }
}

/// Resolve the active patmat config directory (`~/.config/patmat` in production; isolated in tests).
#[allow(dead_code)] // Shared configuration path helper for Phase 2 (#21, #23, #31, #33).
pub fn config_dir() -> Result<PathBuf, PatmatError> {
    ConfigPaths::resolve().map(|p| p.config_dir)
}

/// Resolve the active patmat config file path (`~/.config/patmat/config.toml` in production; isolated in tests).
#[allow(dead_code)] // Shared configuration path helper for Phase 2 (#21, #23, #31, #33).
pub fn config_path() -> Result<PathBuf, PatmatError> {
    ConfigPaths::resolve().map(|p| p.config_path)
}

/// Read `config.toml` read-only without ever creating or modifying the file.
///
/// - Returns `Ok(None)` when the file does not exist.
/// - Follows legitimate user dotfiles symlinks to regular files, while rejecting directories,
///   FIFOs/devices, oversized files (> 1 MiB), and non-UTF-8 content with actionable `NeedsUser`
///   errors.
pub fn read_config_file(path: &Path) -> Result<Option<String>, PatmatError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Cannot inspect config file {}: {e}", path.display()),
            )
            .with_stage("config")
            .with_target(path.to_string_lossy().into_owned())
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false)
            .with_next_step(format!(
                "Check permissions or broken symlink at {} (original file preserved unchanged).",
                path.display()
            )));
        }
    };
    if !meta.file_type().is_file() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("Config path {} is not a regular file.", path.display()),
        )
        .with_stage("config")
        .with_target(path.to_string_lossy().into_owned())
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
        .with_next_step(format!(
            "Replace {} with a regular UTF-8 TOML file.",
            path.display()
        )));
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "Config file {} is {} bytes, exceeding the {MAX_CONFIG_FILE_BYTES}-byte limit.",
                path.display(),
                meta.len()
            ),
        )
        .with_stage("config")
        .with_target(path.to_string_lossy().into_owned())
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
        .with_next_step(format!(
            "Trim {} below {MAX_CONFIG_FILE_BYTES} bytes (original file preserved unchanged).",
            path.display()
        )));
    }
    let bytes = fs::read(path).map_err(|e| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("Cannot read config file {}: {e}", path.display()),
        )
        .with_stage("config")
        .with_target(path.to_string_lossy().into_owned())
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
        .with_next_step(format!(
            "Check file permissions on {} and retry.",
            path.display()
        ))
    })?;
    let text = String::from_utf8(bytes).map_err(|e| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("Config file {} is not valid UTF-8: {e}", path.display()),
        )
        .with_stage("config")
        .with_target(path.to_string_lossy().into_owned())
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
        .with_next_step(format!(
            "Save {} as valid UTF-8 TOML (original file preserved unchanged).",
            path.display()
        ))
    })?;
    Ok(Some(text))
}

/// Resolved private locations for one user's patmat daemon and clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimePaths {
    pub state_dir: PathBuf,
    pub config_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub socket_path: PathBuf,
    pub daemon_lock: PathBuf,
    pub spawn_lock: PathBuf,
    pub log_dir: PathBuf,
    pub backups_dir: PathBuf,
    pub credentials_dir: PathBuf,
    pub test_mode: bool,
    pub uid: u32,
}

impl RuntimePaths {
    /// Resolve production paths, or isolated test paths ONLY when compiled with the `test-support`
    /// feature and `PATMAT_TEST_MODE=1` is set (rulings Q6).
    pub fn resolve() -> Result<Self, PatmatError> {
        let uid = effective_uid();
        let prod_state = production_state_dir(uid)?;
        let prod_config = production_config_dir(uid)?;
        let prod_runtime = production_runtime_dir(uid)?;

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
            let config_dir = match std::env::var("PATMAT_CONFIG_DIR") {
                Ok(raw) if !raw.is_empty() => {
                    validate_test_config_dir(Path::new(&raw), &prod_config, &prod_state)?
                }
                _ => state_dir.join("config"),
            };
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
                credentials_dir: state_dir.join("credentials"),
                state_dir,
                config_dir,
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
            credentials_dir: prod_state.join("credentials"),
            state_dir: prod_state,
            config_dir: prod_config,
            runtime_dir: prod_runtime,
            socket_path,
            test_mode: false,
            uid,
        })
    }

    /// Full path to `config.toml` inside `self.config_dir`.
    pub fn config_path(&self) -> PathBuf {
        self.config_dir.join(CONFIG_FILE_NAME)
    }

    /// Private persisted service lifecycle state (`service-state.json`, mode 0600).
    pub fn service_state_path(&self) -> PathBuf {
        self.state_dir.join("service-state.json")
    }

    /// Private pre-reinstall queue pause gate (`queue-resume-gate.json`, mode 0600).
    #[allow(dead_code)] // Convenience accessor paired with `QueueResumeGateStore` for #46.
    pub fn queue_resume_gate_path(&self) -> PathBuf {
        self.state_dir.join("queue-resume-gate.json")
    }

    /// Private directory storing execution-side cross-service-switch reattach descriptors (`0700`).
    pub fn exec_handles_dir(&self) -> PathBuf {
        self.state_dir.join("exec-handles")
    }

    /// Private directory for host-permitted restricted-client file relay (`0700`; Issue #48).
    pub fn relay_dir(&self) -> PathBuf {
        self.state_dir.join("relay")
    }

    /// Private `0600` daemon-published relay descriptor (`relay/relay.json`).
    pub fn relay_descriptor_path(&self) -> PathBuf {
        self.relay_dir().join("relay.json")
    }

    /// Private `0700` directory holding pending relay request files (`relay/requests/`).
    pub fn relay_requests_dir(&self) -> PathBuf {
        self.relay_dir().join("requests")
    }

    /// Private `0700` directory holding signed relay response files (`relay/responses/`).
    pub fn relay_responses_dir(&self) -> PathBuf {
        self.relay_dir().join("responses")
    }

    /// Private `0700` directory holding requester `flock` lease files (`relay/leases/`).
    pub fn relay_leases_dir(&self) -> PathBuf {
        self.relay_dir().join("leases")
    }

    /// Ephemeral `0600` per-daemon-incarnation bearer token for the optional loopback HTTP entry.
    pub fn loopback_token_path(&self) -> PathBuf {
        self.runtime_dir.join("loopback.token")
    }

    /// Ephemeral `0600` bound loopback socket address file (`127.0.0.1:<port>` or `[::1]:<port>`).
    pub fn loopback_addr_path(&self) -> PathBuf {
        self.runtime_dir.join("loopback.addr")
    }

    /// Per-user OS service / login-autostart unit directory (strictly isolated under
    /// `PATMAT_SERVICE_DIR` or `state_dir/service` when `self.test_mode` is true so tests
    /// NEVER touch real user `~/Library/LaunchAgents` or `~/.config/systemd/user`).
    pub fn service_unit_dir(&self) -> PathBuf {
        #[cfg(feature = "test-support")]
        if self.test_mode {
            if let Ok(raw) = std::env::var("PATMAT_SERVICE_DIR") {
                if !raw.is_empty() {
                    let cand = normalize_tmp_path(Path::new(&raw));
                    if cand.is_absolute() && !is_real_user_patmat_path(&cand) {
                        return cand;
                    }
                }
            }
            return self.state_dir.join("service");
        }
        #[cfg(all(test, not(feature = "test-support")))]
        if self.test_mode {
            return self.state_dir.join("service");
        }

        #[cfg(target_os = "linux")]
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                let xdg_path = PathBuf::from(trimmed);
                if xdg_path.is_absolute()
                    && !xdg_path.components().any(|c| {
                        matches!(
                            c,
                            std::path::Component::ParentDir | std::path::Component::CurDir
                        )
                    })
                {
                    return xdg_path.join("systemd/user");
                }
            }
        }

        let home = effective_user_home(self.uid)
            .or_else(|| std::env::var("HOME").ok().map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/"));
        let rel = patmat_core::service::TargetPlatform::current()
            .unwrap_or(patmat_core::service::TargetPlatform::MacosArm64)
            .default_service_unit_rel_path();
        home.join(rel)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(home)
    }

    /// Full path to the per-user OS service/login-autostart unit file.
    pub fn service_unit_path(&self, platform: patmat_core::service::TargetPlatform) -> PathBuf {
        let fname = Path::new(platform.default_service_unit_rel_path())
            .file_name()
            .unwrap_or_else(|| OsStr::new("patmatd.service"));
        self.service_unit_dir().join(fname)
    }

    /// Create and verify `state_dir`, `logs`, `backups`, and `runtime_dir` with mode `0700` and
    /// same-UID ownership, rejecting symlinks or foreign-owned directories (rulings Q6).
    pub fn ensure_private_dirs(&self) -> Result<(), PatmatError> {
        self.ensure_private_dirs_classified()
            .map_err(PrivatePathCheckError::into_patmat_error)
    }

    pub(crate) fn ensure_private_dirs_classified(&self) -> Result<(), PrivatePathCheckError> {
        ensure_private_dir_classified(&self.state_dir, self.uid)?;
        ensure_private_dir_classified(&self.log_dir, self.uid)?;
        ensure_private_dir_classified(&self.backups_dir, self.uid)?;
        ensure_private_dir_classified(&self.credentials_dir, self.uid)?;
        ensure_private_dir_classified(&self.runtime_dir, self.uid)?;
        Ok(())
    }

    /// Verify an existing socket path is not a symlink and belongs to our effective UID, ensuring
    /// `runtime_dir` exists with mode `0700` first.
    pub fn verify_socket_path_safe(&self) -> Result<(), PatmatError> {
        ensure_private_dir(&self.runtime_dir, self.uid)?;
        let _ = self
            .verify_existing_socket_entry_safe_classified()
            .map_err(PrivatePathCheckError::into_patmat_error)?;
        Ok(())
    }

    /// Verify an existing runtime directory and socket path strictly read-only without creating
    /// directories, changing permissions, or opening lock files.
    ///
    /// Returns `Ok(false)` when either `runtime_dir` or `socket_path` does not exist; returns
    /// `Ok(true)` when both exist and pass symlink, type, ownership, and permission checks.
    pub fn verify_existing_socket_path_safe(&self) -> Result<bool, PatmatError> {
        self.verify_existing_socket_path_safe_classified()
            .map_err(PrivatePathCheckError::into_patmat_error)
    }

    pub(crate) fn verify_existing_socket_path_safe_classified(
        &self,
    ) -> Result<bool, PrivatePathCheckError> {
        if !verify_existing_private_dir_classified(&self.runtime_dir, self.uid)? {
            return Ok(false);
        }
        self.verify_existing_socket_entry_safe_classified()
    }

    fn verify_existing_socket_entry_safe_classified(&self) -> Result<bool, PrivatePathCheckError> {
        match fs::symlink_metadata(&self.socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PrivatePathCheckError::Integrity(
                        PatmatError::new(
                            ErrorCode::DaemonUnavailable,
                            format!(
                                "refusing symlinked socket path {}",
                                self.socket_path.display()
                            ),
                        )
                        .with_stage("daemon"),
                    ));
                }
                #[cfg(unix)]
                if meta.uid() != self.uid {
                    return Err(PrivatePathCheckError::Integrity(
                        PatmatError::new(
                            ErrorCode::AuthDenied,
                            format!(
                                "socket {} is owned by uid {}, expected {}",
                                self.socket_path.display(),
                                meta.uid(),
                                self.uid
                            ),
                        )
                        .with_stage("daemon"),
                    ));
                }
                #[cfg(windows)]
                patmat::sys_windows::verify_owner_only_path(&self.socket_path, "daemon")
                    .map_err(PrivatePathCheckError::Integrity)?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(io) => Err(PrivatePathCheckError::OsIo {
                error: PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("cannot inspect socket {}: {io}", self.socket_path.display()),
                )
                .with_stage("daemon"),
                io,
            }),
        }
    }
}

pub fn effective_uid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(windows)]
    {
        patmat::sys_windows::effective_uid()
    }
}

/// Apply `umask 0077` for the daemon process (rulings Q6).
pub fn set_private_umask() {
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }
}

/// Open a permanent lock file with `O_NOFOLLOW`, mode `0600` (or Windows owner-only DACL),
/// verifying regular-file type and ownership.
pub fn open_private_lock_file(path: &Path, uid: u32) -> Result<File, PatmatError> {
    open_private_lock_file_classified(path, uid).map_err(PrivatePathCheckError::into_patmat_error)
}

#[cfg(windows)]
pub(crate) fn open_private_lock_file_classified(
    path: &Path,
    _uid: u32,
) -> Result<File, PrivatePathCheckError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(PrivatePathCheckError::Integrity(
                    PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("lock path {} is not a regular file", path.display()),
                    )
                    .with_stage("daemon"),
                ));
            }
            patmat::sys_windows::verify_owner_only_path(path, "daemon")
                .map_err(PrivatePathCheckError::Integrity)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(io) => {
            return Err(PrivatePathCheckError::OsIo {
                error: PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("cannot inspect lock file {}: {io}", path.display()),
                )
                .with_stage("daemon"),
                io,
            });
        }
    }
    patmat::sys_windows::open_private_file_windows(path, true, true, true, false, false).map_err(
        |io| {
            let error = PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to open lock file {}: {io}", path.display()),
            )
            .with_stage("daemon");
            // `open_private_file_windows` synthesizes `io::Error::new(PermissionDenied, ...)`
            // without a raw Win32 OS error when rejecting a reparse point or unsafe DACL; only
            // errors carrying a genuine OS error code are eligible to be classified as `OsIo`.
            if io.raw_os_error().is_some() {
                PrivatePathCheckError::OsIo { io, error }
            } else {
                PrivatePathCheckError::Integrity(error)
            }
        },
    )
}

#[cfg(unix)]
pub(crate) fn open_private_lock_file_classified(
    path: &Path,
    uid: u32,
) -> Result<File, PrivatePathCheckError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PrivatePathCheckError::Integrity(
                    PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("refusing symlinked lock file {}", path.display()),
                    )
                    .with_stage("daemon"),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(PrivatePathCheckError::Integrity(
                    PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("lock path {} is not a regular file", path.display()),
                    )
                    .with_stage("daemon"),
                ));
            }
            if meta.uid() != uid {
                return Err(PrivatePathCheckError::Integrity(
                    PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!("lock file {} is owned by another user", path.display()),
                    )
                    .with_stage("daemon"),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(io) => {
            return Err(PrivatePathCheckError::OsIo {
                error: PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("cannot inspect lock file {}: {io}", path.display()),
                )
                .with_stage("daemon"),
                io,
            });
        }
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|io| PrivatePathCheckError::OsIo {
            error: PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to open lock file {}: {io}", path.display()),
            )
            .with_stage("daemon"),
            io,
        })?;

    let meta = file.metadata().map_err(|io| PrivatePathCheckError::OsIo {
        error: PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("cannot stat lock file {}: {io}", path.display()),
        )
        .with_stage("daemon"),
        io,
    })?;
    if !meta.file_type().is_file() || meta.uid() != uid {
        return Err(PrivatePathCheckError::Integrity(
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("lock file {} failed ownership/type check", path.display()),
            )
            .with_stage("daemon"),
        ));
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(file)
}

/// Verify an existing directory strictly read-only without creating directories, changing
/// permissions, or opening lock files.
///
/// - Returns `Ok(false)` when `path` does not exist.
/// - Returns `Ok(true)` when `path` exists, is not a symlink, is a directory, belongs to `uid`,
///   and has no group/world permission bits set (`0700`).
/// - Rejects symlinks, non-directories, wrong UID, unsafe permissions, and other metadata errors.
pub fn verify_existing_private_dir(path: &Path, uid: u32) -> Result<bool, PatmatError> {
    verify_existing_private_dir_classified(path, uid)
        .map_err(PrivatePathCheckError::into_patmat_error)
}

#[cfg(windows)]
pub(crate) fn verify_existing_private_dir_classified(
    path: &Path,
    _uid: u32,
) -> Result<bool, PrivatePathCheckError> {
    match fs::symlink_metadata(path) {
        Ok(_) => patmat::sys_windows::verify_existing_private_dir_windows(path)
            .map_err(PrivatePathCheckError::Integrity),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(io) => Err(PrivatePathCheckError::OsIo {
            error: PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("cannot inspect {}: {io}", path.display()),
            )
            .with_stage("daemon"),
            io,
        }),
    }
}

#[cfg(unix)]
pub(crate) fn verify_existing_private_dir_classified(
    path: &Path,
    uid: u32,
) -> Result<bool, PrivatePathCheckError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PrivatePathCheckError::Integrity(
                    PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("refusing symlinked directory {}", path.display()),
                    )
                    .with_stage("daemon"),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(PrivatePathCheckError::Integrity(
                    PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("path {} exists and is not a directory", path.display()),
                    )
                    .with_stage("daemon"),
                ));
            }
            if meta.uid() != uid {
                return Err(PrivatePathCheckError::Integrity(
                    PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "directory {} is owned by uid {}, expected {}",
                            path.display(),
                            meta.uid(),
                            uid
                        ),
                    )
                    .with_stage("daemon"),
                ));
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                // Reject unsafe group/world permissions instead of silently trusting them (rulings Q6).
                return Err(PrivatePathCheckError::Integrity(
                    PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "directory {} has unsafe permissions {:04o}; expected 0700",
                            path.display(),
                            mode
                        ),
                    )
                    .with_stage("daemon")
                    .with_next_step(format!("Run chmod 0700 \"{}\".", path.display())),
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(io) => Err(PrivatePathCheckError::OsIo {
            error: PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("cannot inspect {}: {io}", path.display()),
            )
            .with_stage("daemon"),
            io,
        }),
    }
}

/// Verify an existing regular file strictly read-only: rejects symlinks, non-regular files,
/// foreign UID ownership, group/world permission bits (`mode & 0o077 != 0`), and sizes exceeding
/// `max_bytes` (Issue #48).
#[cfg(windows)]
pub fn verify_private_regular_file(
    path: &Path,
    _uid: u32,
    max_bytes: u64,
    stage: &'static str,
) -> Result<fs::Metadata, PatmatError> {
    patmat::sys_windows::verify_private_regular_file_windows(path, max_bytes, stage)
}

#[cfg(unix)]
pub fn verify_private_regular_file(
    path: &Path,
    uid: u32,
    max_bytes: u64,
    stage: &'static str,
) -> Result<fs::Metadata, PatmatError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        PatmatError::new(
            if e.kind() == std::io::ErrorKind::NotFound {
                ErrorCode::DaemonUnavailable
            } else {
                ErrorCode::AuthDenied
            },
            format!("cannot inspect private file {}: {e}", path.display()),
        )
        .with_stage(stage)
    })?;
    if meta.file_type().is_symlink() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("refusing symlinked private file {}", path.display()),
        )
        .with_stage(stage));
    }
    if !meta.file_type().is_file() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("private path {} is not a regular file", path.display()),
        )
        .with_stage(stage));
    }
    if meta.uid() != uid {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "private file {} is owned by uid {}, expected {uid}",
                path.display(),
                meta.uid()
            ),
        )
        .with_stage(stage));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "private file {} has unsafe permissions {:04o}; expected 0600",
                path.display(),
                mode
            ),
        )
        .with_stage(stage)
        .with_next_step(format!("Run chmod 0600 \"{}\".", path.display())));
    }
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

/// Ensure a directory exists, is not a symlink, is owned by `uid`, and has mode `0700`.
pub fn ensure_private_dir(path: &Path, uid: u32) -> Result<(), PatmatError> {
    ensure_private_dir_classified(path, uid).map_err(PrivatePathCheckError::into_patmat_error)
}

#[cfg(windows)]
pub(crate) fn ensure_private_dir_classified(
    path: &Path,
    uid: u32,
) -> Result<(), PrivatePathCheckError> {
    if verify_existing_private_dir_classified(path, uid)? {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent).map_err(|io| PrivatePathCheckError::OsIo {
                error: PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("failed to create parent {}: {io}", parent.display()),
                )
                .with_stage("daemon"),
                io,
            })?;
        }
    }
    match patmat::sys_windows::create_private_dir_new_windows(path) {
        Ok(()) => {
            let created =
                patmat_core::windows_file_identity::inspect_dir_identity(path).map_err(|err| {
                    PrivatePathCheckError::Integrity(
                        PatmatError::new(
                            ErrorCode::DaemonUnavailable,
                            format!(
                                "cannot verify newly created directory {}: {err}",
                                path.display()
                            ),
                        )
                        .with_stage("daemon"),
                    )
                })?;
            let protect_res = patmat::sys_windows::apply_owner_only_dacl(path)
                .and_then(|()| patmat::sys_windows::verify_owner_only_path(path, "daemon"))
                .and_then(|()| {
                    patmat_core::windows_file_identity::verify_dir_identity(path, created.identity)
                        .map_err(|err| {
                            PatmatError::new(
                                ErrorCode::AuthDenied,
                                format!(
                                    "newly created directory {} changed identity during DACL protection: {err}",
                                    path.display()
                                ),
                            )
                            .with_stage("daemon")
                        })
                });
            if let Err(err) = protect_res {
                let _ = patmat_core::windows_file_identity::remove_empty_dir_if_identity_matches(
                    path,
                    created.identity,
                );
                return Err(PrivatePathCheckError::Integrity(err));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure_private_dir_classified(path, uid)
        }
        Err(io) => {
            let error = PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to create directory {}: {io}", path.display()),
            )
            .with_stage("daemon");
            // `create_private_dir_new_windows` synthesizes `io::Error::new(PermissionDenied, ...)`
            // without a raw Win32 OS error when `allocate_owner_only_sd()` fails; only genuine OS
            // `CreateDirectoryW` failures carry a raw Win32 error code and qualify as `OsIo`.
            if io.raw_os_error().is_some() {
                Err(PrivatePathCheckError::OsIo { error, io })
            } else {
                Err(PrivatePathCheckError::Integrity(error))
            }
        }
    }
}

#[cfg(unix)]
pub(crate) fn ensure_private_dir_classified(
    path: &Path,
    uid: u32,
) -> Result<(), PrivatePathCheckError> {
    if verify_existing_private_dir_classified(path, uid)? {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            let mut pb = DirBuilder::new();
            pb.recursive(true).mode(0o700);
            pb.create(parent)
                .map_err(|io| PrivatePathCheckError::OsIo {
                    error: PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("failed to create parent {}: {io}", parent.display()),
                    )
                    .with_stage("daemon"),
                    io,
                })?;
        }
    }
    let mut db = DirBuilder::new();
    db.mode(0o700);
    match db.create(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            // Concurrent directory creation race -> re-verify ownership & mode.
            ensure_private_dir_classified(path, uid)
        }
        Err(io) => Err(PrivatePathCheckError::OsIo {
            error: PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to create {}: {io}", path.display()),
            )
            .with_stage("daemon"),
            io,
        }),
    }
}

pub fn validate_sun_path(path: &Path) -> Result<(), PatmatError> {
    #[cfg(unix)]
    {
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
    }
    #[cfg(not(unix))]
    {
        if path.as_os_str().is_empty() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "socket endpoint path must not be empty",
            ));
        }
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

/// Validate an explicit `PATMAT_CONFIG_DIR` override in `PATMAT_TEST_MODE=1`, refusing
/// relative paths or any path pointing at the real user `~/.config/patmat` or `~/.local/state/patmat`.
#[cfg(any(feature = "test-support", test))]
fn validate_test_config_dir(
    raw: &Path,
    prod_config: &Path,
    prod_state: &Path,
) -> Result<PathBuf, PatmatError> {
    let dir = normalize_tmp_path(raw);
    if !dir.is_absolute() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "PATMAT_CONFIG_DIR must be an absolute path",
        ));
    }
    let canon_dir = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
    let canon_prod_cfg =
        fs::canonicalize(prod_config).unwrap_or_else(|_| prod_config.to_path_buf());
    let canon_prod_state =
        fs::canonicalize(prod_state).unwrap_or_else(|_| prod_state.to_path_buf());
    if dir == prod_config
        || dir.starts_with(prod_config)
        || canon_dir == canon_prod_cfg
        || canon_dir.starts_with(&canon_prod_cfg)
        || dir == prod_state
        || dir.starts_with(prod_state)
        || canon_dir == canon_prod_state
        || canon_dir.starts_with(&canon_prod_state)
    {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "PATMAT_TEST_MODE=1 refuses production config or state paths",
        ));
    }
    Ok(dir)
}

/// Return `true` when `raw` points to (or inside) the real OS user's `~/.config/patmat` or
/// `~/.local/state/patmat` derived from `getpwuid(effective_uid())`. Used by `PATMAT_TEST_MODE=1`
/// isolation guards (including `uninstall --purge-data`) so tests can never read or delete real
/// user configuration or runtime state.
#[cfg(feature = "test-support")]
pub(crate) fn is_real_user_patmat_path(raw: &Path) -> bool {
    let uid = effective_uid();
    let Ok(prod_config) = production_config_dir(uid) else {
        return true;
    };
    let Ok(prod_state) = production_state_dir(uid) else {
        return true;
    };
    let dir = normalize_tmp_path(raw);
    let canon_dir = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
    let canon_prod_cfg =
        fs::canonicalize(&prod_config).unwrap_or_else(|_| prod_config.to_path_buf());
    let canon_prod_state =
        fs::canonicalize(&prod_state).unwrap_or_else(|_| prod_state.to_path_buf());
    dir == prod_config
        || dir.starts_with(&prod_config)
        || canon_dir == canon_prod_cfg
        || canon_dir.starts_with(&canon_prod_cfg)
        || dir == prod_state
        || dir.starts_with(&prod_state)
        || canon_dir == canon_prod_state
        || canon_dir.starts_with(&canon_prod_state)
}

/// Resolve the per-user runtime directory for the local IPC endpoint:
/// - On macOS: `/private/tmp/patmat-<uid>` (guaranteed short `sun_path`, rulings Q6).
/// - On Linux: `$XDG_RUNTIME_DIR/patmat` when `XDG_RUNTIME_DIR` is a safe same-UID `0700`
///   non-symlink directory whose `patmatd.sock` fits `MAX_SUN_PATH_BYTES`; otherwise `/tmp/patmat-<uid>`.
/// - On Windows: `%LOCALAPPDATA%\patmat\run` (owner-only DACL).
fn production_runtime_dir(uid: u32) -> Result<PathBuf, PatmatError> {
    #[cfg(target_os = "macos")]
    {
        Ok(PathBuf::from(format!("/private/tmp/patmat-{uid}")))
    }
    #[cfg(target_os = "linux")]
    {
        let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
        Ok(resolve_linux_production_runtime_dir(uid, xdg.as_deref()))
    }
    #[cfg(windows)]
    {
        let _ = uid;
        if let Some(dirs) = patmat::sys_windows::windows_user_dirs_from_env(
            std::env::var("USERPROFILE").ok().as_deref(),
            std::env::var("APPDATA").ok().as_deref(),
            std::env::var("LOCALAPPDATA").ok().as_deref(),
        ) {
            return Ok(dirs.runtime_dir);
        }
        Err(PatmatError::new(
            ErrorCode::DaemonUnavailable,
            "cannot resolve Windows per-user runtime directory (%USERPROFILE%/%LOCALAPPDATA%)",
        ))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Ok(PathBuf::from(format!("/tmp/patmat-{uid}")))
    }
}

/// Pure/testable Linux runtime directory selector preferring a verified private `XDG_RUNTIME_DIR`
/// (with `sun_path` length check) and falling back cleanly to `/tmp/patmat-<uid>`.
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) fn resolve_linux_production_runtime_dir(
    uid: u32,
    xdg_runtime_dir: Option<&str>,
) -> PathBuf {
    if let Some(raw) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let base = PathBuf::from(raw);
        let clean = base.is_absolute()
            && !base.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            });
        if clean && verify_existing_private_dir(&base, uid).ok() == Some(true) {
            let candidate = base.join("patmat");
            if validate_sun_path(&candidate.join("patmatd.sock")).is_ok() {
                return candidate;
            }
        }
    }
    PathBuf::from(format!("/tmp/patmat-{uid}"))
}

/// Resolve production config directory (`~/.config/patmat` on Unix, `%APPDATA%\patmat` on Windows).
fn production_config_dir(uid: u32) -> Result<PathBuf, PatmatError> {
    #[cfg(windows)]
    {
        let _ = uid;
        if let Some(dirs) = patmat::sys_windows::windows_user_dirs_from_env(
            std::env::var("USERPROFILE").ok().as_deref(),
            std::env::var("APPDATA").ok().as_deref(),
            std::env::var("LOCALAPPDATA").ok().as_deref(),
        ) {
            return Ok(dirs.config_dir);
        }
        return Err(PatmatError::new(
            ErrorCode::DaemonUnavailable,
            "cannot resolve Windows user config directory (%USERPROFILE%/%APPDATA%)",
        ));
    }
    #[cfg(unix)]
    {
        if let Some(home) = effective_user_home(uid) {
            return Ok(home.join(".config/patmat"));
        }
        let home = std::env::var("HOME").map_err(|_| {
            PatmatError::new(
                ErrorCode::DaemonUnavailable,
                "cannot resolve effective user home directory",
            )
        })?;
        Ok(PathBuf::from(home).join(".config/patmat"))
    }
}

/// Resolve production state directory (`~/.local/state/patmat` on Unix, `%LOCALAPPDATA%\patmat\state` on Windows).
fn production_state_dir(uid: u32) -> Result<PathBuf, PatmatError> {
    #[cfg(windows)]
    {
        let _ = uid;
        if let Some(dirs) = patmat::sys_windows::windows_user_dirs_from_env(
            std::env::var("USERPROFILE").ok().as_deref(),
            std::env::var("APPDATA").ok().as_deref(),
            std::env::var("LOCALAPPDATA").ok().as_deref(),
        ) {
            return Ok(dirs.state_dir);
        }
        return Err(PatmatError::new(
            ErrorCode::DaemonUnavailable,
            "cannot resolve Windows user state directory (%USERPROFILE%/%LOCALAPPDATA%)",
        ));
    }
    #[cfg(unix)]
    {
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
}

#[cfg(unix)]
fn lookup_passwd_r_with_init_buf<T>(
    uid: u32,
    initial_buf_len: usize,
    extract: impl FnOnce(&libc::passwd) -> Option<T>,
) -> Option<T> {
    const MAX_BUF_LEN: usize = 1024 * 1024;
    let mut buf_len = initial_buf_len.clamp(1, MAX_BUF_LEN);
    loop {
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let mut buf: Vec<u8> = vec![0u8; buf_len];
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == 0 {
            if result.is_null() {
                return None;
            }
            return extract(&pwd);
        }
        let is_erange = rc == libc::ERANGE
            || (rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ERANGE));
        if is_erange && buf_len < MAX_BUF_LEN {
            buf_len = buf_len.saturating_mul(2).min(MAX_BUF_LEN);
            continue;
        }
        return None;
    }
}

#[cfg(unix)]
fn lookup_passwd_r<T>(uid: u32, extract: impl FnOnce(&libc::passwd) -> Option<T>) -> Option<T> {
    const DEFAULT_BUF_LEN: usize = 1024;
    const MAX_BUF_LEN: usize = 1024 * 1024;
    let sys_len = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let init_len = if sys_len > 0 {
        (sys_len as usize).clamp(DEFAULT_BUF_LEN, MAX_BUF_LEN)
    } else {
        DEFAULT_BUF_LEN
    };
    lookup_passwd_r_with_init_buf(uid, init_len, extract)
}

/// Thread-safe POSIX `getpwuid_r` lookup for the local OS user's home directory (`pw_dir`).
#[cfg(unix)]
pub(crate) fn passwd_home_dir_for_uid(uid: u32) -> Option<PathBuf> {
    lookup_passwd_r(uid, |pwd| {
        if pwd.pw_dir.is_null() {
            return None;
        }
        let bytes = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }.to_bytes();
        if bytes.is_empty() {
            None
        } else {
            Some(PathBuf::from(OsStr::from_bytes(bytes)))
        }
    })
}

/// Thread-safe POSIX `getpwuid_r` lookup for the local OS username (`pw_name`, never trusting `$USER`).
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn passwd_username_for_uid(uid: u32) -> Option<String> {
    lookup_passwd_r(uid, |pwd| {
        if pwd.pw_name.is_null() {
            return None;
        }
        let s = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
            .to_str()
            .ok()?
            .trim();
        if s.is_empty() || s.contains('\0') {
            None
        } else {
            Some(s.to_string())
        }
    })
}

fn effective_user_home(uid: u32) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let _ = uid;
        std::env::var("USERPROFILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    }
    #[cfg(unix)]
    {
        passwd_home_dir_for_uid(uid)
    }
}

#[cfg(all(test, unix))]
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
    fn verify_existing_private_dir_is_readonly_and_strict() {
        let dir = TempDir::new().unwrap();
        let uid = effective_uid();

        // Missing directory (including nested missing parent) -> Ok(false) with ZERO creation.
        let missing_parent = dir.path().join("missing-parent");
        let missing = missing_parent.join("runtime");
        assert!(!verify_existing_private_dir(&missing, uid).unwrap());
        assert!(!missing.exists(), "must not create missing target dir");
        assert!(
            !missing_parent.exists(),
            "must not create missing parent dir"
        );

        // Valid 0700 directory -> Ok(true).
        let valid = dir.path().join("valid");
        fs::create_dir(&valid).unwrap();
        fs::set_permissions(&valid, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(verify_existing_private_dir(&valid, uid).unwrap());

        // Symlink to valid directory -> DaemonUnavailable.
        let link = dir.path().join("dir-link");
        symlink(&valid, &link).unwrap();
        assert_eq!(
            verify_existing_private_dir(&link, uid).unwrap_err().code,
            ErrorCode::DaemonUnavailable
        );

        // Dangling symlink -> DaemonUnavailable (not treated as missing).
        let dangling = dir.path().join("dangling-link");
        symlink(dir.path().join("nowhere"), &dangling).unwrap();
        assert_eq!(
            verify_existing_private_dir(&dangling, uid)
                .unwrap_err()
                .code,
            ErrorCode::DaemonUnavailable
        );

        // Regular file -> DaemonUnavailable.
        let file = dir.path().join("not-a-dir");
        fs::write(&file, "x").unwrap();
        assert_eq!(
            verify_existing_private_dir(&file, uid).unwrap_err().code,
            ErrorCode::DaemonUnavailable
        );

        // Non-directory parent (ENOTDIR) -> DaemonUnavailable (not treated as missing).
        let under_file = file.join("child");
        assert_eq!(
            verify_existing_private_dir(&under_file, uid)
                .unwrap_err()
                .code,
            ErrorCode::DaemonUnavailable
        );

        // Unsafe permissions -> AuthDenied and permissions remain unchanged (no chmod).
        let open_dir = dir.path().join("open");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            verify_existing_private_dir(&open_dir, uid)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        let mode_after = fs::symlink_metadata(&open_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode_after, 0o755,
            "read-only verification must never chmod existing directory"
        );
    }

    #[test]
    fn verify_existing_socket_path_safe_is_readonly_and_rejects_unsafe_paths() {
        let dir = TempDir::new().unwrap();
        let uid = effective_uid();
        let mk_paths = |runtime_dir: PathBuf| -> RuntimePaths {
            let state_dir = dir.path().join("state");
            RuntimePaths {
                daemon_lock: state_dir.join("daemon.lock"),
                spawn_lock: state_dir.join("spawn.lock"),
                log_dir: state_dir.join("logs"),
                backups_dir: state_dir.join("backups"),
                credentials_dir: state_dir.join("credentials"),
                config_dir: state_dir.join("config"),
                socket_path: runtime_dir.join("d.sock"),
                state_dir,
                runtime_dir,
                test_mode: true,
                uid,
            }
        };

        // Missing runtime dir -> Ok(false), zero creation.
        let absent_rt = dir.path().join("absent-rt");
        let p_absent = mk_paths(absent_rt.clone());
        assert!(!p_absent.verify_existing_socket_path_safe().unwrap());
        assert!(!absent_rt.exists());
        assert!(!p_absent.state_dir.exists());

        // Existing valid 0700 runtime dir, missing socket -> Ok(false).
        let valid_rt = dir.path().join("valid-rt");
        fs::create_dir(&valid_rt).unwrap();
        fs::set_permissions(&valid_rt, fs::Permissions::from_mode(0o700)).unwrap();
        let p_valid = mk_paths(valid_rt.clone());
        assert!(!p_valid.verify_existing_socket_path_safe().unwrap());
        assert!(!p_valid.socket_path.exists());

        // Symlinked socket (including dangling symlink) -> DaemonUnavailable.
        symlink(dir.path().join("elsewhere.sock"), &p_valid.socket_path).unwrap();
        assert_eq!(
            p_valid.verify_existing_socket_path_safe().unwrap_err().code,
            ErrorCode::DaemonUnavailable
        );

        // Unsafe runtime dir perms -> AuthDenied.
        let bad_rt = dir.path().join("bad-rt");
        fs::create_dir(&bad_rt).unwrap();
        fs::set_permissions(&bad_rt, fs::Permissions::from_mode(0o750)).unwrap();
        let p_bad = mk_paths(bad_rt);
        assert_eq!(
            p_bad.verify_existing_socket_path_safe().unwrap_err().code,
            ErrorCode::AuthDenied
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

    #[test]
    fn config_path_isolation_rejects_prod_and_reads_utf8_safely() {
        let uid = effective_uid();
        let prod_cfg = production_config_dir(uid).unwrap();
        let prod_state = production_state_dir(uid).unwrap();
        assert_ne!(
            prod_cfg, prod_state,
            "config_dir (~/.config/patmat) must stay separate from state_dir (~/.local/state/patmat)"
        );

        // Relative path rejected
        assert_eq!(
            validate_test_config_dir(Path::new("rel/config"), &prod_cfg, &prod_state)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        // Real production ~/.config/patmat rejected
        assert_eq!(
            validate_test_config_dir(&prod_cfg, &prod_cfg, &prod_state)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            validate_test_config_dir(&prod_cfg.join("nested"), &prod_cfg, &prod_state)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        // Real production ~/.local/state/patmat and its subdirectories also rejected
        assert_eq!(
            validate_test_config_dir(&prod_state, &prod_cfg, &prod_state)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            validate_test_config_dir(&prod_state.join("nested"), &prod_cfg, &prod_state)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );

        let dir = TempDir::new().unwrap();
        let isolated = validate_test_config_dir(dir.path(), &prod_cfg, &prod_state).unwrap();
        let cfg_file = isolated.join(CONFIG_FILE_NAME);
        assert_eq!(read_config_file(&cfg_file).unwrap(), None);
        assert!(
            !cfg_file.exists(),
            "reading absent config.toml must never create it"
        );

        // Legitimate symlink to a dotfiles file is allowed
        let real_cfg = dir.path().join("dotfiles-patmat.toml");
        fs::write(&real_cfg, "[presets.fast]\nkind = \"codex\"\n").unwrap();
        symlink(&real_cfg, &cfg_file).unwrap();
        let content = read_config_file(&cfg_file).unwrap().unwrap();
        assert!(content.contains("[presets.fast]"));

        // Non-UTF-8 file fails cleanly without mutating the file
        let bad_utf8 = dir.path().join("bad.toml");
        fs::write(&bad_utf8, [0xff, 0xfe, 0x00]).unwrap();
        let err = read_config_file(&bad_utf8).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(err.recovery, ErrorRecovery::NeedsUser);
        assert!(!err.retry_safe);
        assert_eq!(fs::read(&bad_utf8).unwrap(), vec![0xff, 0xfe, 0x00]);
    }

    #[test]
    fn linux_production_runtime_dir_prefers_private_xdg_and_falls_back_cleanly() {
        let dir = TempDir::new().unwrap();
        let uid = effective_uid();

        // 1. Valid 0700 XDG_RUNTIME_DIR -> `<xdg>/patmat` (when short enough for sun_path).
        let short_base = tempfile::Builder::new()
            .prefix("pmxdg-")
            .tempdir_in(if Path::new("/private/tmp").is_dir() {
                "/private/tmp"
            } else {
                "/tmp"
            })
            .unwrap();
        fs::set_permissions(short_base.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let resolved =
            resolve_linux_production_runtime_dir(uid, Some(short_base.path().to_str().unwrap()));
        assert_eq!(resolved, short_base.path().join("patmat"));

        // 2. World/group-readable XDG_RUNTIME_DIR (0755) -> rejected, falls back to /tmp/patmat-<uid>.
        let open_dir = dir.path().join("open-xdg");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            resolve_linux_production_runtime_dir(uid, Some(open_dir.to_str().unwrap())),
            PathBuf::from(format!("/tmp/patmat-{uid}"))
        );

        // 3. Symlinked XDG_RUNTIME_DIR -> rejected, falls back to /tmp/patmat-<uid>.
        let link_dir = dir.path().join("link-xdg");
        symlink(short_base.path(), &link_dir).unwrap();
        assert_eq!(
            resolve_linux_production_runtime_dir(uid, Some(link_dir.to_str().unwrap())),
            PathBuf::from(format!("/tmp/patmat-{uid}"))
        );

        // 4. Absent XDG_RUNTIME_DIR -> /tmp/patmat-<uid>.
        assert_eq!(
            resolve_linux_production_runtime_dir(uid, None),
            PathBuf::from(format!("/tmp/patmat-{uid}"))
        );
    }

    #[test]
    fn getpwuid_r_handles_erange_retry_and_concurrent_threads() {
        let uid = effective_uid();
        let expected_home = passwd_home_dir_for_uid(uid).expect("current uid must have pw_dir");
        let expected_user = passwd_username_for_uid(uid).expect("current uid must have pw_name");
        assert!(!expected_home.as_os_str().is_empty());
        assert!(!expected_user.is_empty());

        // Start with a tiny 1-byte buffer so ERANGE retry growth loop is deterministically exercised.
        let retried_home = lookup_passwd_r_with_init_buf(uid, 1, |pwd| {
            let bytes = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }.to_bytes();
            Some(PathBuf::from(OsStr::from_bytes(bytes)))
        })
        .expect("ERANGE retry must succeed");
        assert_eq!(retried_home, expected_home);

        // Concurrent multi-threaded lookups must all agree without racing on static buffers.
        let mut handles = Vec::new();
        for _ in 0..8 {
            let eh = expected_home.clone();
            let eu = expected_user.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..64 {
                    assert_eq!(passwd_home_dir_for_uid(uid).as_ref(), Some(&eh));
                    assert_eq!(passwd_username_for_uid(uid).as_ref(), Some(&eu));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::process::Command;
    use tempfile::TempDir;

    #[test]
    fn windows_ensure_private_dir_classified_atomic_dacl_and_error_classification() {
        let dir = TempDir::new().unwrap();
        let uid = effective_uid();

        // 1. Creating a fresh private dir atomically sets and verifies an owner-only DACL.
        let fresh = dir.path().join("private-state");
        ensure_private_dir_classified(&fresh, uid).unwrap();
        patmat::sys_windows::verify_owner_only_path(&fresh, "daemon").unwrap();
        // Re-running on an already-verified private dir succeeds cleanly.
        ensure_private_dir_classified(&fresh, uid).unwrap();

        // 2. Existing directory with broad ACL fails closed as `Integrity` (AuthDenied), never `OsIo`.
        let open_dir = dir.path().join("broad-acl");
        fs::create_dir(&open_dir).unwrap();
        let icacls = Command::new("icacls")
            .args([open_dir.to_str().unwrap(), "/grant", "*S-1-1-0:R"])
            .output();
        if icacls.is_ok_and(|out| out.status.success()) {
            match ensure_private_dir_classified(&open_dir, uid) {
                Err(PrivatePathCheckError::Integrity(err)) => {
                    assert_eq!(err.code, ErrorCode::AuthDenied);
                }
                other => panic!("expected Integrity(AuthDenied) for broad ACL dir, got {other:?}"),
            }
        }

        // 3. Existing NTFS junction fails closed as `Integrity`, never `OsIo`.
        let target_dir = dir.path().join("junction-target");
        fs::create_dir(&target_dir).unwrap();
        let junction = dir.path().join("junction-dir");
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
        assert!(matches!(
            ensure_private_dir_classified(&junction, uid),
            Err(PrivatePathCheckError::Integrity(_))
        ));
        let _ = fs::remove_dir(&junction);

        // 4. Genuine Win32 OS creation failure (parent is a regular file) classifies as `OsIo`.
        let blocker_file = dir.path().join("not-a-dir");
        fs::write(&blocker_file, b"file").unwrap();
        let impossible = blocker_file.join("child");
        assert!(matches!(
            ensure_private_dir_classified(&impossible, uid),
            Err(PrivatePathCheckError::OsIo { .. })
        ));
    }
}
