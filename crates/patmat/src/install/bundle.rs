//! Prebuilt release bundle 6-point pre-replacement verification and atomic swap installer
//! (Issue #47 AC3; ADR 0009, Q7, Q24).
//!
//! Before modifying any existing installation, verifies ALL 6 mandatory dimensions:
//! 1. Version (`bundle-manifest.json`, optional expected version, launcher `VERSION=`)
//! 2. Architecture (manifest target + actual executable header magic/CPU bytes)
//! 3. Launcher (regular non-symlink file, capability marker, version parity)
//! 4. Manifest (strict JSON schema, clean relative paths, required files, no unmanifested executables)
//! 5. Permissions (no symlinks anywhere in bundle, no group/world write bits, exec bits match manifest)
//! 6. Integrity (optional archive SHA-256 against `SHA256SUMS` + every file's SHA-256 and exact size)

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use patmat_core::bundle::parse_octal_mode;
use patmat_core::bundle::{
    BUNDLE_MANIFEST_FILENAME, BinaryArchFormat, BundleCheckKind, BundleCheckResult, BundleManifest,
    BundleVerificationError, BundleVerificationReport, detect_binary_arch, parse_sha256sums,
    validate_bundle_manifest_structure, validate_launcher_content,
};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::ids::hex;
use patmat_core::service::TargetPlatform;
use sha2::{Digest, Sha256};

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 256 * 1024;
const MAX_LAUNCHER_BYTES: u64 = 2 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BundleObjectKind {
    Directory,
    RegularFile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BundleObjectId {
    #[cfg(unix)]
    Unix { dev: u64, ino: u64 },
    #[cfg(windows)]
    Windows(patmat_core::windows_file_identity::WindowsFileIdentity),
    #[cfg(test)]
    Synthetic(u64),
    #[cfg(not(any(unix, windows, test)))]
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InspectedBundleEntry {
    kind: BundleObjectKind,
    id: BundleObjectId,
    len: u64,
    #[cfg(unix)]
    mode: u32,
}

#[derive(Clone, Debug)]
enum BundlePathError {
    NotFound(String),
    SymlinkOrReparse { path: PathBuf, detail: String },
    NotDirectory { path: PathBuf, detail: String },
    NotRegularFile { path: PathBuf, detail: String },
    UnsupportedType { path: PathBuf, detail: String },
    ProbeError { path: PathBuf, detail: String },
    IdentityChanged { path: PathBuf, detail: String },
    TooLarge { path: PathBuf, limit: u64 },
    Io { path: PathBuf, detail: String },
}

impl BundlePathError {
    fn is_unsafe_or_probe(&self) -> bool {
        matches!(
            self,
            Self::SymlinkOrReparse { .. }
                | Self::NotDirectory { .. }
                | Self::NotRegularFile { .. }
                | Self::UnsupportedType { .. }
                | Self::ProbeError { .. }
                | Self::IdentityChanged { .. }
        )
    }
}

impl fmt::Display for BundlePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(msg) => write!(f, "{msg}"),
            Self::SymlinkOrReparse { path, detail } => {
                write!(
                    f,
                    "refusing symlink/reparse point {}: {detail}",
                    path.display()
                )
            }
            Self::NotDirectory { path, detail } => {
                write!(f, "{} is not a regular directory: {detail}", path.display())
            }
            Self::NotRegularFile { path, detail } => {
                write!(f, "{} is not a regular file: {detail}", path.display())
            }
            Self::UnsupportedType { path, detail } => {
                write!(
                    f,
                    "{} has unsupported non-regular file type: {detail}",
                    path.display()
                )
            }
            Self::ProbeError { path, detail } => {
                write!(f, "failed to verify {} safely: {detail}", path.display())
            }
            Self::IdentityChanged { path, detail } => {
                write!(
                    f,
                    "object identity changed for {} before/during open: {detail}",
                    path.display()
                )
            }
            Self::TooLarge { path, limit } => {
                write!(f, "{} exceeds size limit ({limit} bytes)", path.display())
            }
            Self::Io { path, detail } => write!(f, "I/O error on {}: {detail}", path.display()),
        }
    }
}

trait BundleFsOps {
    fn inspect_dir(&self, path: &Path) -> Result<InspectedBundleEntry, BundlePathError>;
    fn inspect_regular_file(&self, path: &Path) -> Result<InspectedBundleEntry, BundlePathError>;
    fn inspect_tree_entry(&self, path: &Path) -> Result<InspectedBundleEntry, BundlePathError>;
    fn read_dir_names(&self, dir: &Path) -> Result<Vec<OsString>, BundlePathError>;
    fn open_regular_file_verified(
        &self,
        path: &Path,
        expected_id: BundleObjectId,
    ) -> Result<(Box<dyn Read>, InspectedBundleEntry), BundlePathError>;
}

struct RealBundleFsOps;

#[cfg(windows)]
fn map_windows_identity_err(
    path: &Path,
    expected_kind: BundleObjectKind,
    err: patmat_core::windows_file_identity::WindowsIdentityError,
) -> BundlePathError {
    use patmat_core::windows_file_identity::WindowsIdentityError;
    match err {
        WindowsIdentityError::NotFound => {
            BundlePathError::NotFound(format!("path not found: {}", path.display()))
        }
        WindowsIdentityError::ReparsePoint => BundlePathError::SymlinkOrReparse {
            path: path.to_path_buf(),
            detail: "path is a symlink, junction, or reparse point".to_string(),
        },
        WindowsIdentityError::WrongObjectKind { .. } => match expected_kind {
            BundleObjectKind::Directory => BundlePathError::NotDirectory {
                path: path.to_path_buf(),
                detail: err.to_string(),
            },
            BundleObjectKind::RegularFile => BundlePathError::NotRegularFile {
                path: path.to_path_buf(),
                detail: err.to_string(),
            },
        },
        WindowsIdentityError::IdentityMismatch { .. } => BundlePathError::IdentityChanged {
            path: path.to_path_buf(),
            detail: err.to_string(),
        },
        WindowsIdentityError::UnstableIdentity | WindowsIdentityError::Io(_) => {
            BundlePathError::ProbeError {
                path: path.to_path_buf(),
                detail: err.to_string(),
            }
        }
    }
}

#[cfg(unix)]
impl BundleFsOps for RealBundleFsOps {
    fn inspect_dir(&self, path: &Path) -> Result<InspectedBundleEntry, BundlePathError> {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                BundlePathError::NotFound(format!("cannot stat {}: {e}", path.display()))
            } else {
                BundlePathError::ProbeError {
                    path: path.to_path_buf(),
                    detail: format!("cannot stat {}: {e}", path.display()),
                }
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(BundlePathError::SymlinkOrReparse {
                path: path.to_path_buf(),
                detail: "directory entry is a symlink".to_string(),
            });
        }
        if !meta.file_type().is_dir() {
            return Err(BundlePathError::NotDirectory {
                path: path.to_path_buf(),
                detail: "entry is not a directory".to_string(),
            });
        }
        Ok(InspectedBundleEntry {
            kind: BundleObjectKind::Directory,
            id: BundleObjectId::Unix {
                dev: meta.dev(),
                ino: meta.ino(),
            },
            len: meta.len(),
            mode: meta.permissions().mode() & 0o777,
        })
    }

    fn inspect_regular_file(&self, path: &Path) -> Result<InspectedBundleEntry, BundlePathError> {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                BundlePathError::NotFound(format!("cannot stat {}: {e}", path.display()))
            } else {
                BundlePathError::ProbeError {
                    path: path.to_path_buf(),
                    detail: format!("cannot stat {}: {e}", path.display()),
                }
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(BundlePathError::SymlinkOrReparse {
                path: path.to_path_buf(),
                detail: "file entry is a symlink".to_string(),
            });
        }
        if !meta.file_type().is_file() {
            return Err(BundlePathError::NotRegularFile {
                path: path.to_path_buf(),
                detail: "entry is not a regular file".to_string(),
            });
        }
        Ok(InspectedBundleEntry {
            kind: BundleObjectKind::RegularFile,
            id: BundleObjectId::Unix {
                dev: meta.dev(),
                ino: meta.ino(),
            },
            len: meta.len(),
            mode: meta.permissions().mode() & 0o777,
        })
    }

    fn inspect_tree_entry(&self, path: &Path) -> Result<InspectedBundleEntry, BundlePathError> {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                BundlePathError::NotFound(format!("cannot stat {}: {e}", path.display()))
            } else {
                BundlePathError::ProbeError {
                    path: path.to_path_buf(),
                    detail: format!("cannot stat {}: {e}", path.display()),
                }
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(BundlePathError::SymlinkOrReparse {
                path: path.to_path_buf(),
                detail: "staged entry is a symlink".to_string(),
            });
        }
        let kind = if meta.file_type().is_dir() {
            BundleObjectKind::Directory
        } else if meta.file_type().is_file() {
            BundleObjectKind::RegularFile
        } else {
            return Err(BundlePathError::UnsupportedType {
                path: path.to_path_buf(),
                detail: "staged entry is neither a regular file nor a directory".to_string(),
            });
        };
        Ok(InspectedBundleEntry {
            kind,
            id: BundleObjectId::Unix {
                dev: meta.dev(),
                ino: meta.ino(),
            },
            len: meta.len(),
            mode: meta.permissions().mode() & 0o777,
        })
    }

    fn read_dir_names(&self, dir: &Path) -> Result<Vec<OsString>, BundlePathError> {
        let entries = fs::read_dir(dir).map_err(|e| BundlePathError::Io {
            path: dir.to_path_buf(),
            detail: e.to_string(),
        })?;
        let mut names = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|e| BundlePathError::Io {
                path: dir.to_path_buf(),
                detail: e.to_string(),
            })?;
            names.push(entry.file_name());
        }
        Ok(names)
    }

    fn open_regular_file_verified(
        &self,
        path: &Path,
        expected_id: BundleObjectId,
    ) -> Result<(Box<dyn Read>, InspectedBundleEntry), BundlePathError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    BundlePathError::SymlinkOrReparse {
                        path: path.to_path_buf(),
                        detail: "entry became a symlink before open".to_string(),
                    }
                } else if e.kind() == std::io::ErrorKind::NotFound {
                    BundlePathError::IdentityChanged {
                        path: path.to_path_buf(),
                        detail: "entry disappeared concurrently before open".to_string(),
                    }
                } else {
                    BundlePathError::Io {
                        path: path.to_path_buf(),
                        detail: format!("cannot open {}: {e}", path.display()),
                    }
                }
            })?;
        let meta = file.metadata().map_err(|e| BundlePathError::ProbeError {
            path: path.to_path_buf(),
            detail: format!("cannot stat open handle: {e}"),
        })?;
        if !meta.file_type().is_file() {
            return Err(BundlePathError::NotRegularFile {
                path: path.to_path_buf(),
                detail: "opened handle is not a regular file".to_string(),
            });
        }
        let actual_id = BundleObjectId::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
        };
        if actual_id != expected_id {
            return Err(BundlePathError::IdentityChanged {
                path: path.to_path_buf(),
                detail: format!("expected {expected_id:?}, opened {actual_id:?}"),
            });
        }
        Ok((
            Box::new(file),
            InspectedBundleEntry {
                kind: BundleObjectKind::RegularFile,
                id: actual_id,
                len: meta.len(),
                mode: meta.permissions().mode() & 0o777,
            },
        ))
    }
}

#[cfg(windows)]
impl BundleFsOps for RealBundleFsOps {
    fn inspect_dir(&self, path: &Path) -> Result<InspectedBundleEntry, BundlePathError> {
        let inspected = patmat_core::windows_file_identity::inspect_dir_identity(path)
            .map_err(|err| map_windows_identity_err(path, BundleObjectKind::Directory, err))?;
        Ok(InspectedBundleEntry {
            kind: BundleObjectKind::Directory,
            id: BundleObjectId::Windows(inspected.identity),
            len: inspected.file_size,
        })
    }

    fn inspect_regular_file(&self, path: &Path) -> Result<InspectedBundleEntry, BundlePathError> {
        let inspected = patmat_core::windows_file_identity::inspect_regular_file_identity(path)
            .map_err(|err| map_windows_identity_err(path, BundleObjectKind::RegularFile, err))?;
        Ok(InspectedBundleEntry {
            kind: BundleObjectKind::RegularFile,
            id: BundleObjectId::Windows(inspected.identity),
            len: inspected.file_size,
        })
    }

    fn inspect_tree_entry(&self, path: &Path) -> Result<InspectedBundleEntry, BundlePathError> {
        use std::os::windows::fs::MetadataExt;
        let meta = fs::symlink_metadata(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                BundlePathError::NotFound(format!("cannot stat {}: {e}", path.display()))
            } else {
                BundlePathError::ProbeError {
                    path: path.to_path_buf(),
                    detail: format!("cannot stat {}: {e}", path.display()),
                }
            }
        })?;
        if meta.file_type().is_symlink()
            || (meta.file_attributes()
                & patmat_core::windows_file_identity::WIN32_FILE_ATTRIBUTE_REPARSE_POINT)
                != 0
        {
            return Err(BundlePathError::SymlinkOrReparse {
                path: path.to_path_buf(),
                detail: "staged entry is a symlink, junction, or reparse point".to_string(),
            });
        }
        if meta.file_type().is_dir() {
            self.inspect_dir(path)
        } else if meta.file_type().is_file() {
            self.inspect_regular_file(path)
        } else {
            Err(BundlePathError::UnsupportedType {
                path: path.to_path_buf(),
                detail: "staged entry is an unsupported non-regular file type".to_string(),
            })
        }
    }

    fn read_dir_names(&self, dir: &Path) -> Result<Vec<OsString>, BundlePathError> {
        let entries = fs::read_dir(dir).map_err(|e| BundlePathError::Io {
            path: dir.to_path_buf(),
            detail: e.to_string(),
        })?;
        let mut names = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|e| BundlePathError::Io {
                path: dir.to_path_buf(),
                detail: e.to_string(),
            })?;
            names.push(entry.file_name());
        }
        Ok(names)
    }

    fn open_regular_file_verified(
        &self,
        path: &Path,
        expected_id: BundleObjectId,
    ) -> Result<(Box<dyn Read>, InspectedBundleEntry), BundlePathError> {
        let (file, opened) = patmat_core::windows_file_identity::open_regular_file_no_reparse(path)
            .map_err(|err| map_windows_identity_err(path, BundleObjectKind::RegularFile, err))?;
        match expected_id {
            BundleObjectId::Windows(exp) => {
                patmat_core::windows_file_identity::verify_identity_matches(exp, opened.identity)
                    .map_err(|err| BundlePathError::IdentityChanged {
                    path: path.to_path_buf(),
                    detail: err.to_string(),
                })?;
            }
            #[cfg(test)]
            BundleObjectId::Synthetic(_) => {
                return Err(BundlePathError::IdentityChanged {
                    path: path.to_path_buf(),
                    detail: "synthetic test identity does not match Windows file identity"
                        .to_string(),
                });
            }
        }
        Ok((
            Box::new(file),
            InspectedBundleEntry {
                kind: BundleObjectKind::RegularFile,
                id: BundleObjectId::Windows(opened.identity),
                len: opened.file_size,
            },
        ))
    }
}

fn prepare_absolute_path(path: &Path) -> Result<PathBuf, BundlePathError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .map_err(|e| BundlePathError::ProbeError {
                path: path.to_path_buf(),
                detail: format!("cannot resolve current working directory: {e}"),
            })?
            .join(path))
    }
}

#[cfg(target_os = "macos")]
fn verify_macos_system_root_alias(
    cur: &Path,
    ops: &dyn BundleFsOps,
    verified: &mut Vec<(PathBuf, BundleObjectId)>,
) -> Result<bool, BundlePathError> {
    let expected_alias = match cur.to_str() {
        Some("/var") => Some(("private/var", "/private/var")),
        Some("/tmp") => Some(("private/tmp", "/private/tmp")),
        Some("/etc") => Some(("private/etc", "/private/etc")),
        _ => None,
    };
    let Some((rel_target, abs_target)) = expected_alias else {
        return Ok(false);
    };
    let link_target = fs::read_link(cur).map_err(|e| BundlePathError::ProbeError {
        path: cur.to_path_buf(),
        detail: format!("cannot verify macOS system prefix {}: {e}", cur.display()),
    })?;
    if link_target != Path::new(rel_target) && link_target != Path::new(abs_target) {
        return Err(BundlePathError::SymlinkOrReparse {
            path: cur.to_path_buf(),
            detail: format!(
                "unexpected symlink target '{}' for system prefix",
                link_target.display()
            ),
        });
    }
    let private_dir = Path::new("/private");
    let private_inspected = ops.inspect_dir(private_dir)?;
    verified.push((private_dir.to_path_buf(), private_inspected.id));
    let real_dir = Path::new(abs_target);
    let real_inspected = ops.inspect_dir(real_dir)?;
    verified.push((real_dir.to_path_buf(), real_inspected.id));
    Ok(true)
}

/// Verify every directory component along `path` (all ancestors, plus `path` itself when
/// `include_leaf` is `true`), returning their verified `(PathBuf, BundleObjectId)` chain.
/// Rejects symlinks, Windows junctions/reparse points, non-directories, and probe failures
/// fail-closed before any leaf file is inspected or opened.
fn verify_dir_chain(
    path: &Path,
    include_leaf: bool,
    ops: &dyn BundleFsOps,
) -> Result<Vec<(PathBuf, BundleObjectId)>, BundlePathError> {
    let abs = prepare_absolute_path(path)?;
    let target_dir = if include_leaf {
        abs.as_path()
    } else {
        abs.parent().ok_or_else(|| BundlePathError::ProbeError {
            path: path.to_path_buf(),
            detail: "path has no parent directory".to_string(),
        })?
    };

    let components: Vec<Component<'_>> = target_dir.components().collect();
    let mut cur = PathBuf::new();
    let mut verified: Vec<(PathBuf, BundleObjectId)> = Vec::new();
    let mut saw_normal = false;

    for (idx, comp) in components.iter().enumerate() {
        let is_final_component = idx + 1 == components.len();
        match comp {
            Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => continue,
            Component::ParentDir => {
                if !cur.pop() {
                    return Err(BundlePathError::ProbeError {
                        path: path.to_path_buf(),
                        detail: "path escapes filesystem root via '..'".to_string(),
                    });
                }
                verified.pop();
            }
            Component::Normal(seg) => {
                saw_normal = true;
                cur.push(seg);
                let is_strict_ancestor = !include_leaf || !is_final_component;
                #[cfg(target_os = "macos")]
                if is_strict_ancestor && verify_macos_system_root_alias(&cur, ops, &mut verified)? {
                    continue;
                }
                #[cfg(not(target_os = "macos"))]
                let _ = is_strict_ancestor;
                let inspected = ops.inspect_dir(&cur)?;
                verified.push((cur.clone(), inspected.id));
            }
        }
    }

    if include_leaf && !saw_normal {
        let inspected = ops.inspect_dir(&cur)?;
        verified.push((cur, inspected.id));
    }

    Ok(verified)
}

fn reverify_dir_chain(
    chain: &[(PathBuf, BundleObjectId)],
    ops: &dyn BundleFsOps,
) -> Result<(), BundlePathError> {
    for (dir, expected_id) in chain {
        let inspected = ops.inspect_dir(dir)?;
        if inspected.id != *expected_id {
            return Err(BundlePathError::IdentityChanged {
                path: dir.clone(),
                detail: format!(
                    "ancestor directory identity changed (expected {expected_id:?}, got {:?})",
                    inspected.id
                ),
            });
        }
    }
    Ok(())
}

fn verify_existing_ancestors_prefix(
    path: &Path,
    ops: &dyn BundleFsOps,
) -> Result<(), BundlePathError> {
    let abs = prepare_absolute_path(path)?;
    let Some(parent) = abs.parent() else {
        return Err(BundlePathError::ProbeError {
            path: path.to_path_buf(),
            detail: "path has no parent directory".to_string(),
        });
    };

    let mut cur = PathBuf::new();
    let mut verified: Vec<(PathBuf, BundleObjectId)> = Vec::new();
    for comp in parent.components() {
        match comp {
            Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => continue,
            Component::ParentDir => {
                if !cur.pop() {
                    return Err(BundlePathError::ProbeError {
                        path: path.to_path_buf(),
                        detail: "path escapes filesystem root via '..'".to_string(),
                    });
                }
                verified.pop();
            }
            Component::Normal(seg) => {
                cur.push(seg);
                #[cfg(target_os = "macos")]
                if verify_macos_system_root_alias(&cur, ops, &mut verified)? {
                    continue;
                }
                match ops.inspect_dir(&cur) {
                    Ok(inspected) => verified.push((cur.clone(), inspected.id)),
                    Err(BundlePathError::NotFound(_)) => break,
                    Err(err) => return Err(err),
                }
            }
        }
    }
    Ok(())
}

type OpenedBundleFile = (Box<dyn Read>, InspectedBundleEntry);
type BundleOpenError = (Option<String>, BundlePathError);

fn open_safe_standalone_file(
    path: &Path,
    max_bytes: Option<u64>,
    ops: &dyn BundleFsOps,
) -> Result<OpenedBundleFile, BundlePathError> {
    let ancestors = verify_dir_chain(path, false, ops)?;
    let pre = ops.inspect_regular_file(path)?;
    if let Some(limit) = max_bytes {
        if pre.len > limit {
            return Err(BundlePathError::TooLarge {
                path: path.to_path_buf(),
                limit,
            });
        }
    }
    let (reader, opened) = ops.open_regular_file_verified(path, pre.id)?;
    reverify_dir_chain(&ancestors, ops)?;
    if let Some(limit) = max_bytes {
        if opened.len > limit {
            return Err(BundlePathError::TooLarge {
                path: path.to_path_buf(),
                limit,
            });
        }
    }
    Ok((reader, opened))
}

fn open_safe_bundle_file(
    staged_dir: &Path,
    root_chain: &[(PathBuf, BundleObjectId)],
    rel_path: &str,
    expected_walked_id: Option<BundleObjectId>,
    max_bytes: Option<u64>,
    ops: &dyn BundleFsOps,
) -> Result<OpenedBundleFile, BundleOpenError> {
    reverify_dir_chain(root_chain, ops).map_err(|err| (None, err))?;

    let rel = Path::new(rel_path);
    let mut rel_chain: Vec<(String, PathBuf, BundleObjectId)> = Vec::new();
    if let Some(rel_parent) = rel.parent() {
        let mut cur_rel = PathBuf::new();
        for comp in rel_parent.components() {
            match comp {
                Component::Normal(seg) => {
                    cur_rel.push(seg);
                    let rel_dir_str = cur_rel.to_string_lossy().replace('\\', "/");
                    let full_dir = staged_dir.join(&cur_rel);
                    let inspected = ops
                        .inspect_dir(&full_dir)
                        .map_err(|err| (Some(rel_dir_str.clone()), err))?;
                    rel_chain.push((rel_dir_str, full_dir, inspected.id));
                }
                Component::CurDir => continue,
                _ => {
                    return Err((
                        Some(rel_path.to_string()),
                        BundlePathError::ProbeError {
                            path: staged_dir.join(rel),
                            detail: format!("unsafe relative path component in '{rel_path}'"),
                        },
                    ));
                }
            }
        }
    }

    let full = staged_dir.join(rel);
    let pre = ops
        .inspect_regular_file(&full)
        .map_err(|err| (Some(rel_path.to_string()), err))?;
    if let Some(walked_id) = expected_walked_id {
        if pre.id != walked_id {
            return Err((
                Some(rel_path.to_string()),
                BundlePathError::IdentityChanged {
                    path: full,
                    detail: format!(
                        "file identity changed after bundle tree walk (expected {walked_id:?}, got {:?})",
                        pre.id
                    ),
                },
            ));
        }
    }
    if let Some(limit) = max_bytes {
        if pre.len > limit {
            return Err((
                Some(rel_path.to_string()),
                BundlePathError::TooLarge { path: full, limit },
            ));
        }
    }

    let (reader, opened) = ops
        .open_regular_file_verified(&full, pre.id)
        .map_err(|err| (Some(rel_path.to_string()), err))?;

    reverify_dir_chain(root_chain, ops).map_err(|err| (None, err))?;
    for (rel_dir_str, full_dir, expected_dir_id) in &rel_chain {
        let cur_dir = ops
            .inspect_dir(full_dir)
            .map_err(|err| (Some(rel_dir_str.clone()), err))?;
        if cur_dir.id != *expected_dir_id {
            return Err((
                Some(rel_dir_str.clone()),
                BundlePathError::IdentityChanged {
                    path: full_dir.clone(),
                    detail: format!(
                        "bundle directory identity changed during open (expected {expected_dir_id:?}, got {:?})",
                        cur_dir.id
                    ),
                },
            ));
        }
    }

    if let Some(limit) = max_bytes {
        if opened.len > limit {
            return Err((
                Some(rel_path.to_string()),
                BundlePathError::TooLarge { path: full, limit },
            ));
        }
    }

    Ok((reader, opened))
}

fn read_bounded_utf8(
    reader: Box<dyn Read>,
    path: &Path,
    limit: u64,
) -> Result<String, BundlePathError> {
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| BundlePathError::Io {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
    if (bytes.len() as u64) > limit {
        return Err(BundlePathError::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    String::from_utf8(bytes).map_err(|e| BundlePathError::Io {
        path: path.to_path_buf(),
        detail: format!("invalid UTF-8: {e}"),
    })
}

fn stream_sha256(mut reader: Box<dyn Read>, display_path: &str) -> Result<(String, u64), String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read error on {display_path}: {e}")),
        }
    }
    Ok((hex(&hasher.finalize()), total))
}

fn is_path_marked_unsafe(rel_path: &str, unsafe_paths: &HashSet<String>) -> bool {
    if unsafe_paths.contains(rel_path) {
        return true;
    }
    let mut prefix = String::new();
    for segment in rel_path.split('/') {
        if segment.is_empty() {
            continue;
        }
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(segment);
        if unsafe_paths.contains(&prefix) {
            return true;
        }
    }
    false
}

fn sha256_regular_file_with_ops(
    path: &Path,
    ops: &dyn BundleFsOps,
) -> Result<(String, u64), String> {
    let (reader, _) = open_safe_standalone_file(path, None, ops).map_err(|e| e.to_string())?;
    stream_sha256(reader, &path.display().to_string())
}

/// Stream a regular file through SHA-256 using a fixed 64 KiB buffer, returning `(hex_sha256, bytes_read)`.
/// Refuses symlinks, Windows reparse points/junctions (including on ancestors), probe errors, and
/// pre-open identity swaps fail-closed.
#[allow(dead_code)] // Invoked by integration tests, unit tests, and bundle tooling.
pub fn sha256_regular_file(path: &Path) -> Result<(String, u64), String> {
    sha256_regular_file_with_ops(path, &RealBundleFsOps)
}

fn verify_archive_checksum_with_ops(
    archive_path: &Path,
    checksums_path: &Path,
    ops: &dyn BundleFsOps,
) -> Result<String, BundleVerificationError> {
    let (sums_reader, _) =
        open_safe_standalone_file(checksums_path, Some(MAX_CHECKSUMS_BYTES), ops).map_err(|e| {
            let message = match e {
                BundlePathError::TooLarge { .. } => "checksums file exceeds size limit".to_string(),
                BundlePathError::SymlinkOrReparse { .. }
                | BundlePathError::NotRegularFile { .. }
                | BundlePathError::NotDirectory { .. } => {
                    format!("checksums file must be a regular non-symlink/non-reparse file: {e}")
                }
                other => format!("cannot verify checksums file safely: {other}"),
            };
            BundleVerificationError {
                check: BundleCheckKind::Integrity,
                path: Some(checksums_path.to_string_lossy().into_owned()),
                message,
            }
        })?;
    let sums_content = read_bounded_utf8(sums_reader, checksums_path, MAX_CHECKSUMS_BYTES)
        .map_err(|e| BundleVerificationError {
            check: BundleCheckKind::Integrity,
            path: Some(checksums_path.to_string_lossy().into_owned()),
            message: match e {
                BundlePathError::TooLarge { .. } => "checksums file exceeds size limit".to_string(),
                other => format!("failed to read checksums file: {other}"),
            },
        })?;
    let archive_name = archive_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| BundleVerificationError {
            check: BundleCheckKind::Integrity,
            path: Some(archive_path.to_string_lossy().into_owned()),
            message: "invalid archive filename".to_string(),
        })?;
    let expected =
        parse_sha256sums(&sums_content, archive_name).map_err(|msg| BundleVerificationError {
            check: BundleCheckKind::Integrity,
            path: Some(archive_name.to_string()),
            message: msg,
        })?;
    let (actual, _) =
        sha256_regular_file_with_ops(archive_path, ops).map_err(|msg| BundleVerificationError {
            check: BundleCheckKind::Integrity,
            path: Some(archive_name.to_string()),
            message: msg,
        })?;
    if actual != expected {
        return Err(BundleVerificationError {
            check: BundleCheckKind::Integrity,
            path: Some(archive_name.to_string()),
            message: format!(
                "archive SHA-256 mismatch for '{archive_name}': expected {expected}, got {actual}"
            ),
        });
    }
    Ok(actual)
}

/// Verify a downloaded release archive against a `SHA256SUMS` file (strictly read-only, zero symlinks/reparse points).
#[allow(dead_code)] // Invoked by integration tests, unit tests, and bundle tooling.
pub fn verify_archive_checksum(
    archive_path: &Path,
    checksums_path: &Path,
) -> Result<String, BundleVerificationError> {
    verify_archive_checksum_with_ops(archive_path, checksums_path, &RealBundleFsOps)
}

#[allow(clippy::too_many_arguments)]
fn walk_bundle_tree(
    root: &Path,
    root_chain: &[(PathBuf, BundleObjectId)],
    rel_prefix: &Path,
    dir_chain: &mut Vec<(PathBuf, BundleObjectId)>,
    out_files: &mut Vec<(String, PathBuf, InspectedBundleEntry)>,
    unsafe_paths: &mut HashSet<String>,
    root_compromised: &mut bool,
    errors: &mut Vec<BundleVerificationError>,
    ops: &dyn BundleFsOps,
) {
    if *root_compromised {
        return;
    }
    let dir_path = if rel_prefix.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_prefix)
    };
    if let Err(err) = reverify_dir_chain(root_chain, ops) {
        *root_compromised = true;
        errors.push(BundleVerificationError {
            check: BundleCheckKind::Permissions,
            path: Some(root.to_string_lossy().into_owned()),
            message: format!("staged bundle root or ancestor became unsafe during walk: {err}"),
        });
        return;
    }
    if let Err(err) = reverify_dir_chain(dir_chain, ops) {
        let rel_str = rel_prefix.to_string_lossy().replace('\\', "/");
        if !rel_str.is_empty() {
            unsafe_paths.insert(rel_str.clone());
        }
        errors.push(BundleVerificationError {
            check: BundleCheckKind::Permissions,
            path: Some(if rel_str.is_empty() {
                dir_path.to_string_lossy().into_owned()
            } else {
                rel_str
            }),
            message: format!("staged directory became unsafe during walk: {err}"),
        });
        return;
    }
    let names = match ops.read_dir_names(&dir_path) {
        Ok(n) => n,
        Err(e) => {
            let rel_str = rel_prefix.to_string_lossy().replace('\\', "/");
            if !rel_str.is_empty() {
                unsafe_paths.insert(rel_str);
            }
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Manifest,
                path: Some(dir_path.to_string_lossy().into_owned()),
                message: format!("cannot read staged directory: {e}"),
            });
            return;
        }
    };
    for name in names {
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let full = root.join(&rel);
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if is_path_marked_unsafe(&rel_str, unsafe_paths) {
            continue;
        }
        let inspected = match ops.inspect_tree_entry(&full) {
            Ok(m) => m,
            Err(BundlePathError::SymlinkOrReparse { detail, .. }) => {
                unsafe_paths.insert(rel_str.clone());
                errors.push(BundleVerificationError {
                    check: BundleCheckKind::Permissions,
                    path: Some(rel_str),
                    message: format!(
                        "staged release bundle must not contain symlinks, reparse points, or junctions ({detail})"
                    ),
                });
                continue;
            }
            Err(BundlePathError::UnsupportedType { .. }) => {
                unsafe_paths.insert(rel_str.clone());
                errors.push(BundleVerificationError {
                    check: BundleCheckKind::Permissions,
                    path: Some(rel_str),
                    message: "staged release bundle contains unsupported non-regular file type"
                        .to_string(),
                });
                continue;
            }
            Err(e) => {
                unsafe_paths.insert(rel_str.clone());
                errors.push(BundleVerificationError {
                    check: BundleCheckKind::Permissions,
                    path: Some(rel_str),
                    message: format!("cannot verify staged entry safely: {e}"),
                });
                continue;
            }
        };
        #[cfg(unix)]
        {
            let mode = inspected.mode;
            if (mode & 0o022) != 0 {
                errors.push(BundleVerificationError {
                    check: BundleCheckKind::Permissions,
                    path: Some(rel_str.clone()),
                    message: format!("staged entry has group/world-writable mode {mode:04o}"),
                });
            }
        }
        match inspected.kind {
            BundleObjectKind::Directory => {
                dir_chain.push((full, inspected.id));
                walk_bundle_tree(
                    root,
                    root_chain,
                    &rel,
                    dir_chain,
                    out_files,
                    unsafe_paths,
                    root_compromised,
                    errors,
                    ops,
                );
                dir_chain.pop();
            }
            BundleObjectKind::RegularFile => {
                out_files.push((rel_str, full, inspected));
            }
        }
    }
}

fn verify_staged_bundle_with_ops(
    staged_dir: &Path,
    expected_target: TargetPlatform,
    expected_version: Option<&str>,
    archive_and_checksums: Option<(&Path, &Path)>,
    ops: &dyn BundleFsOps,
) -> (
    BundleVerificationReport,
    Option<Vec<(PathBuf, BundleObjectId)>>,
) {
    let mut errors: Vec<BundleVerificationError> = Vec::new();
    let mut detected_version: Option<String> = None;

    // Optional archive checksum verification against SHA256SUMS.
    if let Some((archive, sums)) = archive_and_checksums {
        if let Err(err) = verify_archive_checksum_with_ops(archive, sums, ops) {
            errors.push(err);
        }
    }

    // Uniformly verify staged bundle root AND every ancestor directory before any read.
    let root_chain = match verify_dir_chain(staged_dir, true, ops) {
        Ok(chain) => Some(chain),
        Err(BundlePathError::SymlinkOrReparse { path, detail }) => {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Permissions,
                path: Some(path.to_string_lossy().into_owned()),
                message: format!(
                    "staged bundle root or ancestor must not be a symlink, reparse point, or junction ({detail})"
                ),
            });
            None
        }
        Err(BundlePathError::NotDirectory { path, .. }) => {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Manifest,
                path: Some(path.to_string_lossy().into_owned()),
                message: "staged bundle path is not a directory".to_string(),
            });
            None
        }
        Err(BundlePathError::NotFound(msg)) => {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Manifest,
                path: Some(staged_dir.to_string_lossy().into_owned()),
                message: format!("staged bundle directory not readable: {msg}"),
            });
            None
        }
        Err(err) => {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Permissions,
                path: Some(staged_dir.to_string_lossy().into_owned()),
                message: format!("cannot verify staged bundle directory safely: {err}"),
            });
            None
        }
    };

    if let Some(ref root_chain) = root_chain {
        let mut unsafe_paths: HashSet<String> = HashSet::new();
        let mut root_compromised = false;

        let manifest_path = staged_dir.join(BUNDLE_MANIFEST_FILENAME);
        let manifest_opt: Option<BundleManifest> = match open_safe_bundle_file(
            staged_dir,
            root_chain,
            BUNDLE_MANIFEST_FILENAME,
            None,
            Some(MAX_MANIFEST_BYTES),
            ops,
        ) {
            Ok((reader, _opened)) => {
                match read_bounded_utf8(reader, &manifest_path, MAX_MANIFEST_BYTES) {
                    Ok(raw) => match serde_json::from_str::<BundleManifest>(&raw) {
                        Ok(m) => Some(m),
                        Err(e) => {
                            errors.push(BundleVerificationError {
                                check: BundleCheckKind::Manifest,
                                path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                                message: format!("failed to parse bundle-manifest.json: {e}"),
                            });
                            None
                        }
                    },
                    Err(BundlePathError::TooLarge { .. }) => {
                        errors.push(BundleVerificationError {
                        check: BundleCheckKind::Manifest,
                        path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                        message:
                            "bundle-manifest.json is not a valid regular file within size limits"
                                .to_string(),
                    });
                        None
                    }
                    Err(e) => {
                        errors.push(BundleVerificationError {
                            check: BundleCheckKind::Manifest,
                            path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                            message: format!("failed to read bundle-manifest.json: {e}"),
                        });
                        None
                    }
                }
            }
            Err((offending, err)) => {
                if offending.is_none() {
                    root_compromised = true;
                }
                match err {
                    BundlePathError::SymlinkOrReparse { detail, .. } => {
                        unsafe_paths.insert(BUNDLE_MANIFEST_FILENAME.to_string());
                        errors.push(BundleVerificationError {
                            check: BundleCheckKind::Permissions,
                            path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                            message: format!(
                                "bundle-manifest.json must not be a symlink, reparse point, or junction ({detail})"
                            ),
                        });
                    }
                    BundlePathError::NotRegularFile { .. } | BundlePathError::TooLarge { .. } => {
                        unsafe_paths.insert(BUNDLE_MANIFEST_FILENAME.to_string());
                        errors.push(BundleVerificationError {
                            check: BundleCheckKind::Manifest,
                            path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                            message:
                                "bundle-manifest.json is not a valid regular file within size limits"
                                    .to_string(),
                        });
                    }
                    BundlePathError::NotFound(msg) => {
                        errors.push(BundleVerificationError {
                            check: BundleCheckKind::Manifest,
                            path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                            message: format!("missing bundle-manifest.json: {msg}"),
                        });
                    }
                    other => {
                        unsafe_paths.insert(BUNDLE_MANIFEST_FILENAME.to_string());
                        errors.push(BundleVerificationError {
                            check: if other.is_unsafe_or_probe() {
                                BundleCheckKind::Permissions
                            } else {
                                BundleCheckKind::Manifest
                            },
                            path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                            message: format!("cannot verify bundle-manifest.json safely: {other}"),
                        });
                    }
                }
                None
            }
        };

        // Walk staged directory to detect symlinks, reparse points, writable perms, and unmanifested files.
        let mut staged_files = Vec::new();
        if !root_compromised {
            let mut dir_chain = Vec::new();
            walk_bundle_tree(
                staged_dir,
                root_chain,
                Path::new(""),
                &mut dir_chain,
                &mut staged_files,
                &mut unsafe_paths,
                &mut root_compromised,
                &mut errors,
                ops,
            );
        }

        let walked_file_ids: HashMap<String, BundleObjectId> = staged_files
            .iter()
            .map(|(rel, _, meta)| (rel.clone(), meta.id))
            .collect();

        if let Some(manifest) = manifest_opt {
            if !root_compromised {
                detected_version = Some(manifest.patmat_version.clone());
                errors.extend(validate_bundle_manifest_structure(
                    &manifest,
                    expected_target,
                    expected_version,
                ));

                let declared_paths: HashSet<&str> =
                    manifest.files.iter().map(|e| e.path.as_str()).collect();
                for (rel, _, meta) in &staged_files {
                    if rel == BUNDLE_MANIFEST_FILENAME {
                        continue;
                    }
                    if !declared_paths.contains(rel.as_str()) {
                        #[cfg(unix)]
                        let is_exec = (meta.mode & 0o111) != 0;
                        #[cfg(not(unix))]
                        let is_exec = {
                            let _ = meta;
                            let lower = rel.to_ascii_lowercase();
                            lower.ends_with(".exe")
                                || lower.ends_with(".cmd")
                                || lower.ends_with(".bat")
                                || lower.ends_with(".com")
                                || lower.ends_with(".ps1")
                        };
                        errors.push(BundleVerificationError {
                            check: BundleCheckKind::Manifest,
                            path: Some(rel.clone()),
                            message: if is_exec {
                                format!(
                                    "unmanifested executable file '{rel}' present in staged bundle"
                                )
                            } else {
                                format!("unmanifested file '{rel}' present in staged bundle")
                            },
                        });
                    }
                }

                // Per-entry file existence, ancestor/leaf safety, permissions, size, and SHA-256 checks.
                for entry in &manifest.files {
                    if root_compromised {
                        break;
                    }
                    if patmat_core::bundle::validate_relative_bundle_path(&entry.path).is_err() {
                        continue;
                    }
                    if is_path_marked_unsafe(&entry.path, &unsafe_paths) {
                        continue;
                    }

                    let (reader, opened) = match open_safe_bundle_file(
                        staged_dir,
                        root_chain,
                        &entry.path,
                        walked_file_ids.get(&entry.path).copied(),
                        None,
                        ops,
                    ) {
                        Ok(ok) => ok,
                        Err((offending, err)) => {
                            if offending.is_none() {
                                root_compromised = true;
                            }
                            if let Some(bad_rel) = offending {
                                unsafe_paths.insert(bad_rel);
                            }
                            match err {
                                BundlePathError::NotFound(msg) => {
                                    errors.push(BundleVerificationError {
                                        check: BundleCheckKind::Manifest,
                                        path: Some(entry.path.clone()),
                                        message: format!("manifested file missing: {msg}"),
                                    });
                                }
                                other => {
                                    unsafe_paths.insert(entry.path.clone());
                                    let check = if other.is_unsafe_or_probe() {
                                        BundleCheckKind::Permissions
                                    } else {
                                        BundleCheckKind::Integrity
                                    };
                                    errors.push(BundleVerificationError {
                                        check,
                                        path: Some(entry.path.clone()),
                                        message: format!(
                                            "file '{}' failed safety verification: {other}",
                                            entry.path
                                        ),
                                    });
                                }
                            }
                            continue;
                        }
                    };

                    // Permissions verification on the verified handle metadata.
                    #[cfg(unix)]
                    {
                        let actual_mode = opened.mode;
                        if (actual_mode & 0o022) != 0 {
                            errors.push(BundleVerificationError {
                                check: BundleCheckKind::Permissions,
                                path: Some(entry.path.clone()),
                                message: format!(
                                    "file '{}' has unsafe group/world-writable mode {:04o}",
                                    entry.path, actual_mode
                                ),
                            });
                        }
                        if entry.executable
                            && !expected_target.is_windows()
                            && (actual_mode & 0o111) == 0
                        {
                            errors.push(BundleVerificationError {
                                check: BundleCheckKind::Permissions,
                                path: Some(entry.path.clone()),
                                message: format!(
                                    "executable file '{}' is missing execute bit (mode {:04o})",
                                    entry.path, actual_mode
                                ),
                            });
                        }
                        if let Some(exp_mode) = parse_octal_mode(&entry.mode) {
                            if !expected_target.is_windows() && actual_mode != exp_mode {
                                errors.push(BundleVerificationError {
                                    check: BundleCheckKind::Permissions,
                                    path: Some(entry.path.clone()),
                                    message: format!(
                                        "file '{}' mode {:04o} does not match manifest mode {:04o}",
                                        entry.path, actual_mode, exp_mode
                                    ),
                                });
                            }
                        }
                    }
                    #[cfg(not(unix))]
                    let _ = opened;

                    // Size & SHA-256 integrity verification strictly from the verified open handle.
                    match stream_sha256(reader, &entry.path) {
                        Ok((actual_sha, actual_size)) => {
                            if actual_size != entry.size_bytes {
                                errors.push(BundleVerificationError {
                                    check: BundleCheckKind::Integrity,
                                    path: Some(entry.path.clone()),
                                    message: format!(
                                        "size mismatch for '{}': expected {} bytes, got {}",
                                        entry.path, entry.size_bytes, actual_size
                                    ),
                                });
                            }
                            if actual_sha != entry.sha256 {
                                errors.push(BundleVerificationError {
                                    check: BundleCheckKind::Integrity,
                                    path: Some(entry.path.clone()),
                                    message: format!(
                                        "SHA-256 mismatch for '{}': expected {}, got {}",
                                        entry.path, entry.sha256, actual_sha
                                    ),
                                });
                            }
                        }
                        Err(msg) => {
                            unsafe_paths.insert(entry.path.clone());
                            errors.push(BundleVerificationError {
                                check: BundleCheckKind::Integrity,
                                path: Some(entry.path.clone()),
                                message: msg,
                            });
                        }
                    }
                }

                // Architecture verification from actual executable header bytes (strictly verified handle).
                if !root_compromised
                    && patmat_core::bundle::validate_relative_bundle_path(&manifest.binary_path)
                        .is_ok()
                    && !is_path_marked_unsafe(&manifest.binary_path, &unsafe_paths)
                {
                    match open_safe_bundle_file(
                        staged_dir,
                        root_chain,
                        &manifest.binary_path,
                        walked_file_ids.get(&manifest.binary_path).copied(),
                        None,
                        ops,
                    ) {
                        Ok((reader, _opened)) => {
                            let mut hdr = Vec::new();
                            match reader.take(MAX_HEADER_BYTES as u64).read_to_end(&mut hdr) {
                                Ok(_) => {
                                    let expected_fmt =
                                        BinaryArchFormat::expected_for(expected_target);
                                    match detect_binary_arch(&hdr) {
                                        Ok(actual_fmt) if actual_fmt == expected_fmt => {}
                                        Ok(actual_fmt) => {
                                            errors.push(BundleVerificationError {
                                                check: BundleCheckKind::Architecture,
                                                path: Some(manifest.binary_path.clone()),
                                                message: format!(
                                                    "binary '{}' architecture {} does not match expected {} ({})",
                                                    manifest.binary_path,
                                                    actual_fmt.as_str(),
                                                    expected_fmt.as_str(),
                                                    expected_target
                                                ),
                                            });
                                        }
                                        Err(msg) => {
                                            errors.push(BundleVerificationError {
                                                check: BundleCheckKind::Architecture,
                                                path: Some(manifest.binary_path.clone()),
                                                message: format!(
                                                    "binary '{}' header check failed: {msg}",
                                                    manifest.binary_path
                                                ),
                                            });
                                        }
                                    }
                                }
                                Err(e) => {
                                    errors.push(BundleVerificationError {
                                        check: BundleCheckKind::Architecture,
                                        path: Some(manifest.binary_path.clone()),
                                        message: format!("failed to read binary header: {e}"),
                                    });
                                }
                            }
                        }
                        Err((_, BundlePathError::NotFound(_))) => {
                            // Already reported as missing by manifest entry / structure validation.
                        }
                        Err((offending, err)) => {
                            if offending.is_none() {
                                root_compromised = true;
                            }
                            if let Some(bad_rel) = offending {
                                unsafe_paths.insert(bad_rel);
                            }
                            unsafe_paths.insert(manifest.binary_path.clone());
                            errors.push(BundleVerificationError {
                                check: if err.is_unsafe_or_probe() {
                                    BundleCheckKind::Permissions
                                } else {
                                    BundleCheckKind::Architecture
                                },
                                path: Some(manifest.binary_path.clone()),
                                message: format!(
                                    "failed to safely open binary for arch check: {err}"
                                ),
                            });
                        }
                    }
                }

                // Launcher content & version parity check (strictly verified handle).
                if !root_compromised
                    && patmat_core::bundle::validate_relative_bundle_path(&manifest.launcher_path)
                        .is_ok()
                    && !is_path_marked_unsafe(&manifest.launcher_path, &unsafe_paths)
                {
                    let launcher_full = staged_dir.join(&manifest.launcher_path);
                    match open_safe_bundle_file(
                        staged_dir,
                        root_chain,
                        &manifest.launcher_path,
                        walked_file_ids.get(&manifest.launcher_path).copied(),
                        Some(MAX_LAUNCHER_BYTES),
                        ops,
                    ) {
                        Ok((reader, _opened)) => {
                            match read_bounded_utf8(reader, &launcher_full, MAX_LAUNCHER_BYTES) {
                                Ok(content) => {
                                    if let Err(msg) = validate_launcher_content(
                                        expected_target,
                                        &content,
                                        &manifest.patmat_version,
                                    ) {
                                        let kind = if msg.contains("VERSION=") {
                                            BundleCheckKind::Version
                                        } else {
                                            BundleCheckKind::Launcher
                                        };
                                        errors.push(BundleVerificationError {
                                            check: kind,
                                            path: Some(manifest.launcher_path.clone()),
                                            message: msg,
                                        });
                                    }
                                }
                                Err(BundlePathError::TooLarge { .. }) => {
                                    errors.push(BundleVerificationError {
                                        check: BundleCheckKind::Launcher,
                                        path: Some(manifest.launcher_path.clone()),
                                        message: "launcher file exceeds size limit".to_string(),
                                    });
                                }
                                Err(e) => {
                                    errors.push(BundleVerificationError {
                                        check: BundleCheckKind::Launcher,
                                        path: Some(manifest.launcher_path.clone()),
                                        message: format!("launcher is not valid UTF-8: {e}"),
                                    });
                                }
                            }
                        }
                        Err((_, BundlePathError::NotFound(_))) => {
                            // Already reported as missing by manifest entry / structure validation.
                        }
                        Err((_, BundlePathError::TooLarge { .. })) => {
                            errors.push(BundleVerificationError {
                                check: BundleCheckKind::Launcher,
                                path: Some(manifest.launcher_path.clone()),
                                message: "launcher file exceeds size limit".to_string(),
                            });
                        }
                        Err((offending, err)) => {
                            if let Some(bad_rel) = offending {
                                unsafe_paths.insert(bad_rel);
                            }
                            unsafe_paths.insert(manifest.launcher_path.clone());
                            errors.push(BundleVerificationError {
                                check: if err.is_unsafe_or_probe() {
                                    BundleCheckKind::Permissions
                                } else {
                                    BundleCheckKind::Launcher
                                },
                                path: Some(manifest.launcher_path.clone()),
                                message: format!("failed to safely open launcher: {err}"),
                            });
                        }
                    }
                }
            }
        }
    }

    let mut failed_by_kind: HashMap<BundleCheckKind, Vec<&str>> = HashMap::new();
    for err in &errors {
        failed_by_kind
            .entry(err.check)
            .or_default()
            .push(err.message.as_str());
    }

    let checks = BundleCheckKind::ALL
        .iter()
        .copied()
        .map(|kind| match failed_by_kind.get(&kind) {
            Some(msgs) => BundleCheckResult {
                check: kind,
                ok: false,
                detail: msgs.join("; "),
            },
            None => BundleCheckResult {
                check: kind,
                ok: true,
                detail: format!("{} verified", kind.as_str()),
            },
        })
        .collect();

    let ok = errors.is_empty();
    let report = BundleVerificationReport {
        ok,
        target: Some(expected_target),
        patmat_version: detected_version,
        checks,
        errors,
    };
    (report, if ok { root_chain } else { None })
}

/// Strictly read-only 6-point verification of an unpacked staged release bundle directory.
/// NEVER modifies any file and NEVER executes the staged binary.
pub fn verify_staged_bundle(
    staged_dir: &Path,
    expected_target: TargetPlatform,
    expected_version: Option<&str>,
    archive_and_checksums: Option<(&Path, &Path)>,
) -> BundleVerificationReport {
    verify_staged_bundle_with_ops(
        staged_dir,
        expected_target,
        expected_version,
        archive_and_checksums,
        &RealBundleFsOps,
    )
    .0
}

#[allow(dead_code)] // Invoked by integration tests, unit tests, and release bundle installer flows.
fn install_verified_bundle_with_ops(
    staged_dir: &Path,
    install_root: &Path,
    expected_target: TargetPlatform,
    expected_version: Option<&str>,
    archive_and_checksums: Option<(&Path, &Path)>,
    ops: &dyn BundleFsOps,
) -> Result<BundleVerificationReport, Box<(BundleVerificationReport, PatmatError)>> {
    let (report, verified_root_chain) = verify_staged_bundle_with_ops(
        staged_dir,
        expected_target,
        expected_version,
        archive_and_checksums,
        ops,
    );
    if !report.ok {
        let first = report
            .errors
            .first()
            .map(|e| format!("{}: {}", e.check.as_str(), e.message))
            .unwrap_or_else(|| "release bundle verification failed".to_string());
        let err = PatmatError::new(
            ErrorCode::InstallFailed,
            format!(
                "prebuilt release bundle failed verification ({first}); existing installation was left untouched."
            ),
        )
        .with_stage("install")
        .with_next_step(
            "Retry the download or install from source with `install.sh --from-source`.",
        );
        return Err(Box::new((report, err)));
    }

    if let Some(ref chain) = verified_root_chain {
        if let Err(e) = reverify_dir_chain(chain, ops) {
            return Err(Box::new((
                report,
                PatmatError::new(
                    ErrorCode::InstallFailed,
                    format!(
                        "staged bundle root changed before swap ({e}); existing installation was left untouched."
                    ),
                )
                .with_stage("install"),
            )));
        }
    }

    if let Err(e) = verify_existing_ancestors_prefix(install_root, ops) {
        return Err(Box::new((
            report,
            PatmatError::new(
                ErrorCode::InstallFailed,
                format!(
                    "install root ancestor failed safety verification ({e}); existing installation was left untouched."
                ),
            )
            .with_stage("install"),
        )));
    }

    match ops.inspect_tree_entry(install_root) {
        Ok(_) | Err(BundlePathError::NotFound(_)) => {}
        Err(e) => {
            return Err(Box::new((
                report,
                PatmatError::new(
                    ErrorCode::InstallFailed,
                    format!(
                        "refusing to replace unsafe install root {} ({e}); existing installation was left untouched.",
                        install_root.display()
                    ),
                )
                .with_stage("install"),
            )));
        }
    }

    let parent = install_root.parent().ok_or_else(|| {
        Box::new((
            report.clone(),
            PatmatError::new(
                ErrorCode::InstallFailed,
                format!(
                    "install root {} has no parent directory",
                    install_root.display()
                ),
            )
            .with_stage("install"),
        ))
    })?;
    if let Err(e) = fs::create_dir_all(parent) {
        return Err(Box::new((
            report,
            PatmatError::new(
                ErrorCode::InstallFailed,
                format!("failed to prepare {}: {e}", parent.display()),
            )
            .with_stage("install"),
        )));
    }

    let mut backup_path: Option<PathBuf> = None;
    if fs::symlink_metadata(install_root).is_ok() {
        let base = install_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("pat-mat");
        let bak = parent.join(format!(
            ".{base}.prev.{}.{}",
            std::process::id(),
            crate::sys::now_utc_ms()
        ));
        if let Err(e) = fs::rename(install_root, &bak) {
            return Err(Box::new((
                report,
                PatmatError::new(
                    ErrorCode::InstallFailed,
                    format!(
                        "failed to move existing {} aside safely: {e} (original untouched)",
                        install_root.display()
                    ),
                )
                .with_stage("install"),
            )));
        }
        backup_path = Some(bak);
    }

    if let Err(e) = fs::rename(staged_dir, install_root) {
        if let Some(ref bak) = backup_path {
            let _ = fs::rename(bak, install_root);
        }
        return Err(Box::new((
            report,
            PatmatError::new(
                ErrorCode::InstallFailed,
                format!(
                    "failed to move verified bundle into {}: {e} (previous installation restored)",
                    install_root.display()
                ),
            )
            .with_stage("install"),
        )));
    }

    if let Some(bak) = backup_path {
        let _ = fs::remove_dir_all(&bak);
    }
    Ok(report)
}

/// Verify a staged release bundle across all 6 checks BEFORE atomically swapping it into
/// `install_root`. If ANY check fails, `install_root` is NEVER modified or damaged!
#[allow(dead_code)] // Invoked by integration tests and release bundle installer flows.
pub fn install_verified_bundle(
    staged_dir: &Path,
    install_root: &Path,
    expected_target: TargetPlatform,
    expected_version: Option<&str>,
    archive_and_checksums: Option<(&Path, &Path)>,
) -> Result<BundleVerificationReport, Box<(BundleVerificationReport, PatmatError)>> {
    install_verified_bundle_with_ops(
        staged_dir,
        install_root,
        expected_target,
        expected_version,
        archive_and_checksums,
        &RealBundleFsOps,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat_core::bundle::{BUNDLE_MANIFEST_SCHEMA_VERSION, BundleFileEntry};
    use tempfile::TempDir;

    fn build_valid_staged_bundle(
        root: &Path,
        target: TargetPlatform,
        version: &str,
        binary_bytes: &[u8],
    ) {
        fs::create_dir_all(root.join("scripts")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("mods/patmat")).unwrap();

        let launcher = format!(
            "#!/usr/bin/env bash\n# patmat-capability: zero-write-dry-run-v1\nVERSION={version}\n"
        );
        let files: Vec<(&str, Vec<u8>, u32, bool)> = vec![
            ("scripts/patmat", launcher.into_bytes(), 0o755, true),
            ("bin/patmat-rs", binary_bytes.to_vec(), 0o755, true),
            ("SKILL.md", b"# pat-mat skill\n".to_vec(), 0o644, false),
            ("mods/patmat/main.js", b"// mod\n".to_vec(), 0o644, false),
            (
                "mods/patmat/mod.json",
                br#"{"id":"patmat"}"#.to_vec(),
                0o644,
                false,
            ),
        ];

        let mut entries = Vec::new();
        for (rel, data, mode, executable) in files {
            let p = root.join(rel);
            fs::write(&p, &data).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            let (sha, size) = sha256_regular_file(&p).unwrap();
            entries.push(BundleFileEntry {
                path: rel.to_string(),
                sha256: sha,
                size_bytes: size,
                mode: format!("{mode:04o}"),
                executable,
                required: true,
            });
        }

        let manifest = BundleManifest {
            schema_version: BUNDLE_MANIFEST_SCHEMA_VERSION,
            patmat_version: version.to_string(),
            target,
            os: target.os().to_string(),
            arch: target.arch().to_string(),
            launcher_path: target.launcher_rel_path().to_string(),
            binary_path: target.binary_rel_path().to_string(),
            git_commit: Some("deadbeef".to_string()),
            files: entries,
        };
        let manifest_path = root.join(BUNDLE_MANIFEST_FILENAME);
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[test]
    fn verify_and_install_bundle_enforces_all_six_checks_and_protects_existing_install() {
        let dir = TempDir::new().unwrap();
        let existing = dir.path().join("pat-mat");
        fs::create_dir_all(&existing).unwrap();
        fs::write(existing.join("SENTINEL"), "v0-keep-me").unwrap();

        let macho_arm64 = [0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01, 0, 0, 0, 0];

        // 1. Valid bundle passes all 6 checks.
        let staged_ok = dir.path().join("staged-ok");
        build_valid_staged_bundle(
            &staged_ok,
            TargetPlatform::MacosArm64,
            "0.1.0",
            &macho_arm64,
        );
        let report =
            verify_staged_bundle(&staged_ok, TargetPlatform::MacosArm64, Some("0.1.0"), None);
        assert!(report.ok, "unexpected errors: {:?}", report.errors);
        assert_eq!(report.checks.len(), 6);

        // 2. Tampered checksum fails Integrity and leaves existing install untouched.
        let staged_bad_sha = dir.path().join("staged-bad-sha");
        build_valid_staged_bundle(
            &staged_bad_sha,
            TargetPlatform::MacosArm64,
            "0.1.0",
            &macho_arm64,
        );
        fs::write(staged_bad_sha.join("SKILL.md"), "tampered").unwrap();
        let (rep, _err) = *install_verified_bundle(
            &staged_bad_sha,
            &existing,
            TargetPlatform::MacosArm64,
            Some("0.1.0"),
            None,
        )
        .unwrap_err();
        assert!(!rep.ok);
        assert!(
            rep.errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Integrity)
        );
        assert_eq!(
            fs::read_to_string(existing.join("SENTINEL")).unwrap(),
            "v0-keep-me"
        );

        // 3. Wrong binary architecture (ELF x64 inside macos-arm64 bundle) fails Architecture.
        let mut elf_x64 = [0u8; 24];
        elf_x64[0..4].copy_from_slice(b"\x7fELF");
        elf_x64[4] = 2;
        elf_x64[5] = 1;
        elf_x64[18..20].copy_from_slice(&62u16.to_le_bytes());
        let staged_bad_arch = dir.path().join("staged-bad-arch");
        build_valid_staged_bundle(
            &staged_bad_arch,
            TargetPlatform::MacosArm64,
            "0.1.0",
            &elf_x64,
        );
        let arch_rep = verify_staged_bundle(
            &staged_bad_arch,
            TargetPlatform::MacosArm64,
            Some("0.1.0"),
            None,
        );
        assert!(!arch_rep.ok);
        assert!(
            arch_rep
                .errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Architecture)
        );

        // 4. World-writable file fails Permissions (POSIX mode bits).
        #[cfg(unix)]
        {
            let staged_bad_perm = dir.path().join("staged-bad-perm");
            build_valid_staged_bundle(
                &staged_bad_perm,
                TargetPlatform::MacosArm64,
                "0.1.0",
                &macho_arm64,
            );
            fs::set_permissions(
                staged_bad_perm.join("SKILL.md"),
                fs::Permissions::from_mode(0o666),
            )
            .unwrap();
            let perm_rep = verify_staged_bundle(
                &staged_bad_perm,
                TargetPlatform::MacosArm64,
                Some("0.1.0"),
                None,
            );
            assert!(!perm_rep.ok);
            assert!(
                perm_rep
                    .errors
                    .iter()
                    .any(|e| e.check == BundleCheckKind::Permissions)
            );
        }

        // 5. Verified install swaps atomically and replaces existing install.
        let installed = install_verified_bundle(
            &staged_ok,
            &existing,
            TargetPlatform::MacosArm64,
            Some("0.1.0"),
            None,
        )
        .unwrap();
        assert!(installed.ok);
        assert!(!existing.join("SENTINEL").exists());
        assert!(existing.join("bin/patmat-rs").is_file());
    }

    fn make_pe_x64_header() -> Vec<u8> {
        let mut pe = vec![0u8; 128];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x58..0x5a].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
        pe
    }

    fn build_valid_windows_staged_bundle(root: &Path, version: &str) {
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("mods/patmat")).unwrap();

        let target = TargetPlatform::WindowsX64;
        let launcher = format!(
            "@echo off\r\nREM patmat-capability: zero-write-dry-run-v1\r\nset VERSION={version}\r\n\"%~dp0patmat-rs.exe\" %*\r\n"
        );
        let files: Vec<(&str, Vec<u8>, u32, bool)> = vec![
            ("bin/patmat.cmd", launcher.into_bytes(), 0o755, true),
            ("bin/patmat-rs.exe", make_pe_x64_header(), 0o755, true),
            ("SKILL.md", b"# pat-mat skill\n".to_vec(), 0o644, false),
            ("mods/patmat/main.js", b"// mod\n".to_vec(), 0o644, false),
            (
                "mods/patmat/mod.json",
                br#"{"id":"patmat"}"#.to_vec(),
                0o644,
                false,
            ),
        ];

        let mut entries = Vec::new();
        for (rel, data, mode, executable) in files {
            let p = root.join(rel);
            fs::write(&p, &data).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            let (sha, size) = sha256_regular_file(&p).unwrap();
            entries.push(BundleFileEntry {
                path: rel.to_string(),
                sha256: sha,
                size_bytes: size,
                mode: format!("{mode:04o}"),
                executable,
                required: true,
            });
        }

        let manifest = BundleManifest {
            schema_version: BUNDLE_MANIFEST_SCHEMA_VERSION,
            patmat_version: version.to_string(),
            target,
            os: target.os().to_string(),
            arch: target.arch().to_string(),
            launcher_path: target.launcher_rel_path().to_string(),
            binary_path: target.binary_rel_path().to_string(),
            git_commit: Some("deadbeef".to_string()),
            files: entries,
        };
        let manifest_path = root.join(BUNDLE_MANIFEST_FILENAME);
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[derive(Clone)]
    enum FaultMode {
        ProbeError,
        ReparsePoint,
        SwapBeforeOpen,
        SwapOnNthOpen(usize),
        SwapDirOnNthInspect(usize),
    }

    struct InterceptingBundleFsOps {
        faults: HashMap<PathBuf, FaultMode>,
        open_counts: std::cell::RefCell<HashMap<PathBuf, usize>>,
        inspect_dir_counts: std::cell::RefCell<HashMap<PathBuf, usize>>,
        opened_log: std::cell::RefCell<Vec<PathBuf>>,
    }

    impl InterceptingBundleFsOps {
        fn new(faults: Vec<(PathBuf, FaultMode)>) -> Self {
            Self {
                faults: faults.into_iter().collect(),
                open_counts: std::cell::RefCell::new(HashMap::new()),
                inspect_dir_counts: std::cell::RefCell::new(HashMap::new()),
                opened_log: std::cell::RefCell::new(Vec::new()),
            }
        }

        fn open_count(&self, path: &Path) -> usize {
            self.open_counts.borrow().get(path).copied().unwrap_or(0)
        }

        fn total_opens(&self) -> usize {
            self.opened_log.borrow().len()
        }
    }

    impl BundleFsOps for InterceptingBundleFsOps {
        fn inspect_dir(&self, path: &Path) -> Result<InspectedBundleEntry, BundlePathError> {
            let count = {
                let mut map = self.inspect_dir_counts.borrow_mut();
                let entry = map.entry(path.to_path_buf()).or_insert(0);
                *entry += 1;
                *entry
            };
            if let Some(fault) = self.faults.get(path) {
                match fault {
                    FaultMode::ProbeError => {
                        return Err(BundlePathError::ProbeError {
                            path: path.to_path_buf(),
                            detail: "injected directory probe failure".to_string(),
                        });
                    }
                    FaultMode::ReparsePoint => {
                        return Err(BundlePathError::SymlinkOrReparse {
                            path: path.to_path_buf(),
                            detail: "injected NTFS junction / reparse point".to_string(),
                        });
                    }
                    FaultMode::SwapDirOnNthInspect(n) if count >= *n => {
                        let mut real = RealBundleFsOps.inspect_dir(path)?;
                        real.id = BundleObjectId::Synthetic(9000 + count as u64);
                        return Ok(real);
                    }
                    _ => {}
                }
            }
            RealBundleFsOps.inspect_dir(path)
        }

        fn inspect_regular_file(
            &self,
            path: &Path,
        ) -> Result<InspectedBundleEntry, BundlePathError> {
            if let Some(fault) = self.faults.get(path) {
                match fault {
                    FaultMode::ProbeError => {
                        return Err(BundlePathError::ProbeError {
                            path: path.to_path_buf(),
                            detail: "injected file probe failure".to_string(),
                        });
                    }
                    FaultMode::ReparsePoint => {
                        return Err(BundlePathError::SymlinkOrReparse {
                            path: path.to_path_buf(),
                            detail: "injected reparse point / symlink".to_string(),
                        });
                    }
                    _ => {}
                }
            }
            RealBundleFsOps.inspect_regular_file(path)
        }

        fn inspect_tree_entry(&self, path: &Path) -> Result<InspectedBundleEntry, BundlePathError> {
            if let Some(fault) = self.faults.get(path) {
                match fault {
                    FaultMode::ProbeError => {
                        return Err(BundlePathError::ProbeError {
                            path: path.to_path_buf(),
                            detail: "injected tree entry probe failure".to_string(),
                        });
                    }
                    FaultMode::ReparsePoint => {
                        return Err(BundlePathError::SymlinkOrReparse {
                            path: path.to_path_buf(),
                            detail: "injected NTFS junction / reparse point".to_string(),
                        });
                    }
                    _ => {}
                }
            }
            RealBundleFsOps.inspect_tree_entry(path)
        }

        fn read_dir_names(&self, dir: &Path) -> Result<Vec<OsString>, BundlePathError> {
            RealBundleFsOps.read_dir_names(dir)
        }

        fn open_regular_file_verified(
            &self,
            path: &Path,
            expected_id: BundleObjectId,
        ) -> Result<(Box<dyn Read>, InspectedBundleEntry), BundlePathError> {
            let count = {
                let mut map = self.open_counts.borrow_mut();
                let entry = map.entry(path.to_path_buf()).or_insert(0);
                *entry += 1;
                *entry
            };
            self.opened_log.borrow_mut().push(path.to_path_buf());
            if let Some(fault) = self.faults.get(path) {
                match fault {
                    FaultMode::SwapBeforeOpen => {
                        return RealBundleFsOps
                            .open_regular_file_verified(path, BundleObjectId::Synthetic(42));
                    }
                    FaultMode::SwapOnNthOpen(n) if count == *n => {
                        return RealBundleFsOps
                            .open_regular_file_verified(path, BundleObjectId::Synthetic(99));
                    }
                    _ => {}
                }
            }
            RealBundleFsOps.open_regular_file_verified(path, expected_id)
        }
    }

    #[test]
    fn fix25_bundle_seam_rejects_probe_error_reparse_swap_and_aborts_subsequent_reads() {
        let dir = TempDir::new().unwrap();
        let existing = dir.path().join("existing-install");
        fs::create_dir_all(&existing).unwrap();
        fs::write(existing.join("SENTINEL"), "existing-install-intact").unwrap();
        let external_sentinel = dir.path().join("external-sentinel.txt");
        fs::write(&external_sentinel, "do-not-touch").unwrap();

        let staged_parent = dir.path().join("stage-parent");
        let staged = staged_parent.join("windows-bundle");
        build_valid_windows_staged_bundle(&staged, "0.2.0");

        let archive = dir.path().join("patmat-0.2.0-windows-x64.zip");
        fs::write(&archive, b"PK\x03\x04mock-archive").unwrap();
        let (archive_sha, _) = sha256_regular_file(&archive).unwrap();
        let sums = dir.path().join("SHA256SUMS");
        fs::write(
            &sums,
            format!("{archive_sha}  patmat-0.2.0-windows-x64.zip\n"),
        )
        .unwrap();

        // 0. Sanity: valid Windows x64 bundle + archive + SHA256SUMS passes all 6 checks!
        let ok_report = verify_staged_bundle(
            &staged,
            TargetPlatform::WindowsX64,
            Some("0.2.0"),
            Some((&archive, &sums)),
        );
        assert!(
            ok_report.ok,
            "valid Windows bundle failed: {:?}",
            ok_report.errors
        );
        assert_eq!(ok_report.checks.len(), 6);
        assert!(ok_report.checks.iter().all(|c| c.ok));

        // 1. Probe error & junction/reparse on bundle root or its ancestor -> fail-closed, 0 file opens!
        for (target_path, mode) in [
            (staged.clone(), FaultMode::ProbeError),
            (staged.clone(), FaultMode::ReparsePoint),
            (staged_parent.clone(), FaultMode::ProbeError),
            (staged_parent.clone(), FaultMode::ReparsePoint),
        ] {
            let ops = InterceptingBundleFsOps::new(vec![(target_path, mode)]);
            let err = install_verified_bundle_with_ops(
                &staged,
                &existing,
                TargetPlatform::WindowsX64,
                Some("0.2.0"),
                None,
                &ops,
            )
            .unwrap_err();
            assert!(!err.0.ok);
            assert!(
                err.0
                    .errors
                    .iter()
                    .any(|e| e.check == BundleCheckKind::Permissions)
            );
            assert_eq!(
                ops.total_opens(),
                0,
                "unsafe root/ancestor must abort before opening any file"
            );
            assert_eq!(
                fs::read_to_string(existing.join("SENTINEL")).unwrap(),
                "existing-install-intact"
            );
        }

        // 2. Unsafe checksum file (probe error / reparse / swap) -> fail-closed & archive NEVER opened!
        for mode in [
            FaultMode::ProbeError,
            FaultMode::ReparsePoint,
            FaultMode::SwapBeforeOpen,
        ] {
            let ops = InterceptingBundleFsOps::new(vec![(sums.clone(), mode)]);
            let (rep, _) = verify_staged_bundle_with_ops(
                &staged,
                TargetPlatform::WindowsX64,
                Some("0.2.0"),
                Some((&archive, &sums)),
                &ops,
            );
            assert!(!rep.ok);
            assert!(
                rep.errors
                    .iter()
                    .any(|e| e.check == BundleCheckKind::Integrity)
            );
            assert_eq!(
                ops.open_count(&archive),
                0,
                "unsafe SHA256SUMS must abort before opening archive"
            );
        }

        // 3. Unsafe archive file (probe error / reparse / swap) -> fail-closed!
        for mode in [
            FaultMode::ProbeError,
            FaultMode::ReparsePoint,
            FaultMode::SwapBeforeOpen,
        ] {
            let ops = InterceptingBundleFsOps::new(vec![(archive.clone(), mode.clone())]);
            let (rep, _) = verify_staged_bundle_with_ops(
                &staged,
                TargetPlatform::WindowsX64,
                Some("0.2.0"),
                Some((&archive, &sums)),
                &ops,
            );
            assert!(!rep.ok);
            assert!(
                rep.errors
                    .iter()
                    .any(|e| e.check == BundleCheckKind::Integrity)
            );
            if !matches!(mode, FaultMode::SwapBeforeOpen) {
                assert_eq!(ops.open_count(&archive), 0);
            }
        }

        // 4. Unsafe bundle-manifest.json (probe error / reparse / swap) -> fail-closed & manifest never read on probe/reparse!
        let manifest_path = staged.join(BUNDLE_MANIFEST_FILENAME);
        for mode in [
            FaultMode::ProbeError,
            FaultMode::ReparsePoint,
            FaultMode::SwapBeforeOpen,
        ] {
            let ops = InterceptingBundleFsOps::new(vec![(manifest_path.clone(), mode.clone())]);
            let (rep, _) = verify_staged_bundle_with_ops(
                &staged,
                TargetPlatform::WindowsX64,
                Some("0.2.0"),
                None,
                &ops,
            );
            assert!(!rep.ok);
            assert!(
                rep.errors
                    .iter()
                    .any(|e| e.check == BundleCheckKind::Permissions)
            );
            if !matches!(mode, FaultMode::SwapBeforeOpen) {
                assert_eq!(ops.open_count(&manifest_path), 0);
            }
        }

        // 5. Unsafe internal ancestor (`bin` junction/probe error) -> aborts ALL reads under `bin/`
        //    (neither manifest entry SHA-256 nor binary header opens `bin/patmat-rs.exe`)!
        let bin_dir = staged.join("bin");
        let bin_file = staged.join("bin/patmat-rs.exe");
        for mode in [FaultMode::ProbeError, FaultMode::ReparsePoint] {
            let ops = InterceptingBundleFsOps::new(vec![(bin_dir.clone(), mode)]);
            let (rep, _) = verify_staged_bundle_with_ops(
                &staged,
                TargetPlatform::WindowsX64,
                Some("0.2.0"),
                None,
                &ops,
            );
            assert!(!rep.ok);
            assert!(
                rep.errors
                    .iter()
                    .any(|e| e.check == BundleCheckKind::Permissions)
            );
            assert_eq!(
                ops.open_count(&bin_file),
                0,
                "unsafe bin/ ancestor must abort both SHA-256 and binary header opens"
            );
        }

        // 6. Unsafe binary leaf & launcher leaf (reparse / probe error) -> 0 opens across BOTH
        //    manifest SHA-256 and header/launcher checks!
        let launcher_file = staged.join("bin/patmat.cmd");
        for leaf in [&bin_file, &launcher_file] {
            for mode in [FaultMode::ProbeError, FaultMode::ReparsePoint] {
                let ops = InterceptingBundleFsOps::new(vec![(leaf.clone(), mode)]);
                let (rep, _) = verify_staged_bundle_with_ops(
                    &staged,
                    TargetPlatform::WindowsX64,
                    Some("0.2.0"),
                    None,
                    &ops,
                );
                assert!(!rep.ok);
                assert!(
                    rep.errors
                        .iter()
                        .any(|e| e.check == BundleCheckKind::Permissions)
                );
                assert_eq!(
                    ops.open_count(leaf),
                    0,
                    "unsafe leaf {} must never be opened by SHA-256, header, or launcher checks",
                    leaf.display()
                );
            }
        }

        // 7. Swap before open on `bin/patmat-rs.exe`: first open fails identity check -> binary
        //    header check MUST abort immediately and NOT open it a second time!
        let ops_bin_swap =
            InterceptingBundleFsOps::new(vec![(bin_file.clone(), FaultMode::SwapBeforeOpen)]);
        let (rep_bin_swap, _) = verify_staged_bundle_with_ops(
            &staged,
            TargetPlatform::WindowsX64,
            Some("0.2.0"),
            None,
            &ops_bin_swap,
        );
        assert!(!rep_bin_swap.ok);
        assert!(
            rep_bin_swap
                .errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Permissions)
        );
        assert_eq!(
            ops_bin_swap.open_count(&bin_file),
            1,
            "once swap-before-open fails during manifest entry check, binary header check must abort immediately"
        );

        // 8. Swap before open specifically on 2nd open of launcher (after SHA-256 passed, before
        //    launcher content verification) -> rejected fail-closed!
        let ops_launcher_swap2 = InterceptingBundleFsOps::new(vec![(
            launcher_file.clone(),
            FaultMode::SwapOnNthOpen(2),
        )]);
        let (rep_l2, _) = verify_staged_bundle_with_ops(
            &staged,
            TargetPlatform::WindowsX64,
            Some("0.2.0"),
            None,
            &ops_launcher_swap2,
        );
        assert!(!rep_l2.ok);
        assert!(
            rep_l2
                .errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Permissions)
        );

        // 9. Ancestor directory swapped right after open (before reading) -> rejected fail-closed!
        let ops_dir_swap = InterceptingBundleFsOps::new(vec![(
            bin_dir.clone(),
            FaultMode::SwapDirOnNthInspect(3),
        )]);
        let (rep_dir_swap, _) = verify_staged_bundle_with_ops(
            &staged,
            TargetPlatform::WindowsX64,
            Some("0.2.0"),
            None,
            &ops_dir_swap,
        );
        assert!(!rep_dir_swap.ok);
        assert!(
            rep_dir_swap
                .errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Permissions)
        );

        // External sentinel & existing install remained 100% untouched throughout every failure.
        assert_eq!(
            fs::read_to_string(&external_sentinel).unwrap(),
            "do-not-touch"
        );
        assert_eq!(
            fs::read_to_string(existing.join("SENTINEL")).unwrap(),
            "existing-install-intact"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fix25_bundle_real_symlinks_across_all_surfaces_protect_existing_install_and_sentinel() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let existing = dir.path().join("existing-patmat");
        fs::create_dir_all(&existing).unwrap();
        fs::write(existing.join("SENTINEL"), "keep-existing-install").unwrap();

        let external = dir.path().join("external");
        fs::create_dir_all(&external).unwrap();
        let sentinel = external.join("sentinel.txt");
        fs::write(&sentinel, "external-sentinel-intact").unwrap();

        let macho_arm64 = [0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01, 0, 0, 0, 0];

        // 1. Symlinked bundle root -> rejected.
        let real_bundle = dir.path().join("real-bundle");
        build_valid_staged_bundle(
            &real_bundle,
            TargetPlatform::MacosArm64,
            "0.1.0",
            &macho_arm64,
        );
        let root_link = dir.path().join("bundle-root-link");
        symlink(&real_bundle, &root_link).unwrap();
        let (rep, _) = *install_verified_bundle(
            &root_link,
            &existing,
            TargetPlatform::MacosArm64,
            Some("0.1.0"),
            None,
        )
        .unwrap_err();
        assert!(!rep.ok);
        assert!(
            rep.errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Permissions)
        );

        // 2. Symlinked ancestor directory above bundle root -> rejected.
        let parent_real = dir.path().join("parent-real");
        let nested_bundle = parent_real.join("nested");
        build_valid_staged_bundle(
            &nested_bundle,
            TargetPlatform::MacosArm64,
            "0.1.0",
            &macho_arm64,
        );
        let parent_link = dir.path().join("parent-link");
        symlink(&parent_real, &parent_link).unwrap();
        let rep_anc = verify_staged_bundle(
            &parent_link.join("nested"),
            TargetPlatform::MacosArm64,
            Some("0.1.0"),
            None,
        );
        assert!(!rep_anc.ok);
        assert!(
            rep_anc
                .errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Permissions)
        );

        // 3. Symlinked internal `bin/` directory pointing to external dir -> rejected!
        let sym_bin_bundle = dir.path().join("sym-bin-bundle");
        build_valid_staged_bundle(
            &sym_bin_bundle,
            TargetPlatform::MacosArm64,
            "0.1.0",
            &macho_arm64,
        );
        let ext_bin = external.join("bin");
        fs::create_dir_all(&ext_bin).unwrap();
        fs::copy(
            sym_bin_bundle.join("bin/patmat-rs"),
            ext_bin.join("patmat-rs"),
        )
        .unwrap();
        fs::remove_dir_all(sym_bin_bundle.join("bin")).unwrap();
        symlink(&ext_bin, sym_bin_bundle.join("bin")).unwrap();
        let rep_bin_dir = verify_staged_bundle(
            &sym_bin_bundle,
            TargetPlatform::MacosArm64,
            Some("0.1.0"),
            None,
        );
        assert!(!rep_bin_dir.ok);
        assert!(
            rep_bin_dir
                .errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Permissions)
        );

        // 4. Symlinked bundle-manifest.json -> rejected.
        let sym_manifest_bundle = dir.path().join("sym-manifest-bundle");
        build_valid_staged_bundle(
            &sym_manifest_bundle,
            TargetPlatform::MacosArm64,
            "0.1.0",
            &macho_arm64,
        );
        let ext_manifest = external.join("bundle-manifest.json");
        fs::copy(
            sym_manifest_bundle.join(BUNDLE_MANIFEST_FILENAME),
            &ext_manifest,
        )
        .unwrap();
        fs::remove_file(sym_manifest_bundle.join(BUNDLE_MANIFEST_FILENAME)).unwrap();
        symlink(
            &ext_manifest,
            sym_manifest_bundle.join(BUNDLE_MANIFEST_FILENAME),
        )
        .unwrap();
        let rep_manifest = verify_staged_bundle(
            &sym_manifest_bundle,
            TargetPlatform::MacosArm64,
            Some("0.1.0"),
            None,
        );
        assert!(!rep_manifest.ok);
        assert!(
            rep_manifest
                .errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Permissions)
        );

        // 5. Symlinked SHA256SUMS and symlinked archive -> both rejected.
        let archive = dir.path().join("patmat-0.1.0-macos-arm64.tar.gz");
        fs::write(&archive, b"archive-data").unwrap();
        let (sha, _) = sha256_regular_file(&archive).unwrap();
        let real_sums = external.join("SHA256SUMS.real");
        fs::write(
            &real_sums,
            format!("{sha}  patmat-0.1.0-macos-arm64.tar.gz\n"),
        )
        .unwrap();
        let sums_link = dir.path().join("SHA256SUMS.link");
        symlink(&real_sums, &sums_link).unwrap();
        assert!(verify_archive_checksum(&archive, &sums_link).is_err());

        let archive_link = dir.path().join("patmat-0.1.0-macos-arm64.tar.gz.link");
        symlink(&archive, &archive_link).unwrap();
        let real_sums_for_link = dir.path().join("SHA256SUMS.for-link");
        fs::write(
            &real_sums_for_link,
            format!("{sha}  patmat-0.1.0-macos-arm64.tar.gz.link\n"),
        )
        .unwrap();
        assert!(verify_archive_checksum(&archive_link, &real_sums_for_link).is_err());

        // 6. Symlinked launcher and symlinked binary -> both rejected.
        let sym_launcher = dir.path().join("sym-launcher-bundle");
        build_valid_staged_bundle(
            &sym_launcher,
            TargetPlatform::MacosArm64,
            "0.1.0",
            &macho_arm64,
        );
        fs::remove_file(sym_launcher.join("scripts/patmat")).unwrap();
        symlink(&sentinel, sym_launcher.join("scripts/patmat")).unwrap();
        let rep_l = verify_staged_bundle(
            &sym_launcher,
            TargetPlatform::MacosArm64,
            Some("0.1.0"),
            None,
        );
        assert!(!rep_l.ok);
        assert!(
            rep_l
                .errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Permissions)
        );

        let sym_bin = dir.path().join("sym-binfile-bundle");
        build_valid_staged_bundle(&sym_bin, TargetPlatform::MacosArm64, "0.1.0", &macho_arm64);
        fs::remove_file(sym_bin.join("bin/patmat-rs")).unwrap();
        symlink(&sentinel, sym_bin.join("bin/patmat-rs")).unwrap();
        let rep_b = verify_staged_bundle(&sym_bin, TargetPlatform::MacosArm64, Some("0.1.0"), None);
        assert!(!rep_b.ok);
        assert!(
            rep_b
                .errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Permissions)
        );

        // 7. Symlinked install_root -> install_verified_bundle refuses fail-closed and preserves external target!
        let symlink_install_root = dir.path().join("install-root-link");
        symlink(&external, &symlink_install_root).unwrap();
        let err_root = install_verified_bundle(
            &real_bundle,
            &symlink_install_root,
            TargetPlatform::MacosArm64,
            Some("0.1.0"),
            None,
        )
        .unwrap_err();
        assert!(err_root.1.message.contains("unsafe install root"));

        assert_eq!(
            fs::read_to_string(&sentinel).unwrap(),
            "external-sentinel-intact"
        );
        assert_eq!(
            fs::read_to_string(existing.join("SENTINEL")).unwrap(),
            "keep-existing-install"
        );
    }

    #[cfg(windows)]
    #[test]
    fn fix25_windows_native_bundle_rejects_junctions_and_preserves_existing_install() {
        use std::process::Command;

        let dir = TempDir::new().unwrap();
        let existing = dir.path().join("existing-install");
        fs::create_dir_all(&existing).unwrap();
        fs::write(existing.join("SENTINEL"), "win-existing-intact").unwrap();

        let real_bundle = dir.path().join("real-win-bundle");
        build_valid_windows_staged_bundle(&real_bundle, "0.2.0");

        let junction_root = dir.path().join("junction-root");
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junction_root.to_str().unwrap(),
                real_bundle.to_str().unwrap(),
            ])
            .status()
            .expect("invoke mklink /J");
        assert!(status.success(), "mklink /J failed");

        let err = install_verified_bundle(
            &junction_root,
            &existing,
            TargetPlatform::WindowsX64,
            Some("0.2.0"),
            None,
        )
        .unwrap_err();
        assert!(!err.0.ok);
        assert!(
            err.0
                .errors
                .iter()
                .any(|e| e.check == BundleCheckKind::Permissions)
        );
        assert_eq!(
            fs::read_to_string(existing.join("SENTINEL")).unwrap(),
            "win-existing-intact"
        );
        let _ = fs::remove_dir(&junction_root);
    }
}
