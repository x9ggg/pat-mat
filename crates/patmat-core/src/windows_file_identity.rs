//! Stable Windows filesystem object identity (`volume_serial` + `file_id`) and reparse-point
//! verification helpers (FIX-03).
//!
//! Placed in `patmat-core` so both `patmat-store` and `patmat` share one audited implementation
//! without introducing reverse crate dependencies or extra Cargo crates.
//!
//! - Pure cross-platform types and attribute/identity validation helpers compile and are tested on
//!   all targets (macOS, Linux, Windows).
//! - Native Win32 FFI (`kernel32` only) compiles strictly under `#[cfg(windows)]`.

use std::fmt;
use std::io;

/// Win32 `FILE_ATTRIBUTE_DIRECTORY`.
pub const WIN32_FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
/// Win32 `FILE_ATTRIBUTE_REPARSE_POINT` (covers symlinks, NTFS junctions, and mount points).
pub const WIN32_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
/// Win32 `FILE_TYPE_DISK` returned by `GetFileType` for regular disk files and directories.
pub const WIN32_FILE_TYPE_DISK: u32 = 0x0001;
/// Win32 `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` so inspection handles never
/// block normal concurrent rename or cleanup operations.
pub const WIN32_FULL_SHARE_MODE: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
/// Win32 `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` so directories and reparse
/// points can be opened directly without traversing symlinks or junctions.
pub const WIN32_INSPECT_OPEN_FLAGS: u32 = 0x0200_0000 | 0x0020_0000;

/// Expected filesystem object kind when inspecting a Windows path or handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WindowsObjectKind {
    Directory,
    RegularFile,
}

/// Source Win32 API used to populate [`WindowsFileIdentity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WindowsFileIdKind {
    /// 64-bit volume serial + 128-bit file ID from `GetFileInformationByHandleEx(FileIdInfo)`.
    FileId128,
    /// 32-bit volume serial + 64-bit file index from `GetFileInformationByHandle`.
    FileIndex64,
}

/// Stable kernel object identity for a Windows directory or regular file.
///
/// Unlike `(size, mtime)`, this identity stays constant across normal child-file renames inside a
/// directory and across same-volume renames of a file, while changing when an object is replaced
/// by a newly created directory/file or swapped for a reparse point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WindowsFileIdentity {
    pub kind: WindowsFileIdKind,
    pub volume_serial: u64,
    pub file_id_lo: u64,
    pub file_id_hi: u64,
}

impl WindowsFileIdentity {
    /// Construct from `GetFileInformationByHandleEx(FileIdInfo)` values, failing closed when the
    /// volume serial and 128-bit file ID are all zero.
    pub fn from_file_id_128(volume_serial: u64, file_id_bytes: [u8; 16]) -> Option<Self> {
        let lo = u64::from_le_bytes([
            file_id_bytes[0],
            file_id_bytes[1],
            file_id_bytes[2],
            file_id_bytes[3],
            file_id_bytes[4],
            file_id_bytes[5],
            file_id_bytes[6],
            file_id_bytes[7],
        ]);
        let hi = u64::from_le_bytes([
            file_id_bytes[8],
            file_id_bytes[9],
            file_id_bytes[10],
            file_id_bytes[11],
            file_id_bytes[12],
            file_id_bytes[13],
            file_id_bytes[14],
            file_id_bytes[15],
        ]);
        if volume_serial == 0 && lo == 0 && hi == 0 {
            return None;
        }
        Some(Self {
            kind: WindowsFileIdKind::FileId128,
            volume_serial,
            file_id_lo: lo,
            file_id_hi: hi,
        })
    }

    /// Construct from `GetFileInformationByHandle` values, failing closed when both the volume
    /// serial and 64-bit file index are zero.
    pub fn from_file_index_64(
        volume_serial: u32,
        file_index_high: u32,
        file_index_low: u32,
    ) -> Option<Self> {
        let lo = (u64::from(file_index_high) << 32) | u64::from(file_index_low);
        if volume_serial == 0 && lo == 0 {
            return None;
        }
        Some(Self {
            kind: WindowsFileIdKind::FileIndex64,
            volume_serial: u64::from(volume_serial),
            file_id_lo: lo,
            file_id_hi: 0,
        })
    }
}

/// Verified non-reparse metadata and stable identity captured from an open Windows handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsInspectedObject {
    pub kind: WindowsObjectKind,
    pub identity: WindowsFileIdentity,
    pub file_size: u64,
}

/// Fail-closed error returned when inspecting, verifying, or unlinking a Windows filesystem object.
#[derive(Debug)]
pub enum WindowsIdentityError {
    NotFound,
    ReparsePoint,
    WrongObjectKind {
        expected: WindowsObjectKind,
        actual_attributes: u32,
        actual_file_type: u32,
    },
    UnstableIdentity,
    IdentityMismatch {
        expected: WindowsFileIdentity,
        actual: WindowsFileIdentity,
    },
    Io(io::Error),
}

impl fmt::Display for WindowsIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "path not found"),
            Self::ReparsePoint => write!(f, "path is a symlink, junction, or reparse point"),
            Self::WrongObjectKind {
                expected,
                actual_attributes,
                actual_file_type,
            } => write!(
                f,
                "unexpected Windows object kind (expected {expected:?}, attributes=0x{actual_attributes:08x}, file_type=0x{actual_file_type:04x})"
            ),
            Self::UnstableIdentity => {
                write!(
                    f,
                    "filesystem did not report a stable non-zero volume/file identity"
                )
            }
            Self::IdentityMismatch { expected, actual } => write!(
                f,
                "Windows object identity changed (expected {expected:?}, found {actual:?})"
            ),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for WindowsIdentityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// Validate Win32 handle attributes and `GetFileType` result against `expected_kind`.
///
/// Rejects reparse points (symlinks, NTFS junctions, mount points), wrong directory/file kind,
/// and non-disk device handles (`CON`, `NUL`, named pipes, etc.).
pub fn validate_windows_handle_attributes(
    expected_kind: WindowsObjectKind,
    file_attributes: u32,
    file_type: u32,
) -> Result<(), WindowsIdentityError> {
    if (file_attributes & WIN32_FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(WindowsIdentityError::ReparsePoint);
    }
    let is_dir = (file_attributes & WIN32_FILE_ATTRIBUTE_DIRECTORY) != 0;
    match expected_kind {
        WindowsObjectKind::Directory => {
            if !is_dir || file_type != WIN32_FILE_TYPE_DISK {
                return Err(WindowsIdentityError::WrongObjectKind {
                    expected: expected_kind,
                    actual_attributes: file_attributes,
                    actual_file_type: file_type,
                });
            }
        }
        WindowsObjectKind::RegularFile => {
            if is_dir || file_type != WIN32_FILE_TYPE_DISK {
                return Err(WindowsIdentityError::WrongObjectKind {
                    expected: expected_kind,
                    actual_attributes: file_attributes,
                    actual_file_type: file_type,
                });
            }
        }
    }
    Ok(())
}

/// Verify that `actual` matches `expected`, returning [`WindowsIdentityError::IdentityMismatch`]
/// on any difference.
pub fn verify_identity_matches(
    expected: WindowsFileIdentity,
    actual: WindowsFileIdentity,
) -> Result<(), WindowsIdentityError> {
    if actual != expected {
        return Err(WindowsIdentityError::IdentityMismatch { expected, actual });
    }
    Ok(())
}

/// Return `true` when a `GetFileInformationByHandleEx(FileIdInfo)` Win32 error code indicates the
/// volume does not support 128-bit `FileIdInfo`, permitting fallback to `GetFileInformationByHandle`.
pub const fn is_file_id_info_fallback_error(win32_err: i32) -> bool {
    matches!(
        win32_err,
        1   // ERROR_INVALID_FUNCTION
        | 50 // ERROR_NOT_SUPPORTED
        | 87 // ERROR_INVALID_PARAMETER
    )
}

#[cfg(windows)]
mod native {
    use super::*;
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::Path;
    use std::ptr;

    const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

    const GENERIC_READ: u32 = 0x8000_0000;
    const DELETE_ACCESS: u32 = 0x0001_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const OPEN_EXISTING: u32 = 3;

    const FILE_DISPOSITION_INFO_CLASS: u32 = 4;
    const FILE_ID_INFO_CLASS: u32 = 18;

    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PATH_NOT_FOUND: i32 = 3;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FileTime {
        _dw_low_date_time: u32,
        _dw_high_date_time: u32,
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

    #[repr(C)]
    #[allow(dead_code)]
    struct FileDispositionInfo {
        delete_file: u8,
    }

    const _: () = assert!(std::mem::size_of::<ByHandleFileInformation>() == 52);
    const _: () = assert!(std::mem::size_of::<FileIdInfo>() == 24);
    const _: () = assert!(std::mem::size_of::<FileDispositionInfo>() == 1);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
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
        fn SetFileInformationByHandle(
            h_file: *mut c_void,
            file_information_class: u32,
            lp_file_information: *mut c_void,
            dw_buffer_size: u32,
        ) -> i32;
    }

    struct OwnedHandle(*mut c_void);

    impl OwnedHandle {
        fn from_raw(raw: *mut c_void) -> Option<Self> {
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(raw))
            }
        }

        fn into_file(self) -> File {
            let raw = self.0;
            std::mem::forget(self);
            // SAFETY: `raw` is a valid non-null, non-INVALID_HANDLE_VALUE handle owned solely by
            // `self`, and `std::mem::forget(self)` transfers ownership to `std::fs::File`.
            unsafe { File::from_raw_handle(raw) }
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

    fn path_to_wide_null(path: &Path) -> Result<Vec<u16>, WindowsIdentityError> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(WindowsIdentityError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows path contains interior NUL",
            )));
        }
        wide.push(0);
        Ok(wide)
    }

    fn open_raw_no_reparse(
        path: &Path,
        desired_access: u32,
    ) -> Result<OwnedHandle, WindowsIdentityError> {
        let wide = path_to_wide_null(path)?;
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                WIN32_FULL_SHARE_MODE,
                ptr::null_mut(),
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

    fn inspect_handle_raw(
        handle: *mut c_void,
        expected_kind: WindowsObjectKind,
    ) -> Result<WindowsInspectedObject, WindowsIdentityError> {
        let file_type = unsafe { GetFileType(handle) };
        let mut info: ByHandleFileInformation = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle, &raw mut info) } == 0 {
            let err = io::Error::last_os_error();
            if file_type != WIN32_FILE_TYPE_DISK {
                return Err(WindowsIdentityError::WrongObjectKind {
                    expected: expected_kind,
                    actual_attributes: 0,
                    actual_file_type: file_type,
                });
            }
            return Err(WindowsIdentityError::Io(err));
        }

        validate_windows_handle_attributes(expected_kind, info.dw_file_attributes, file_type)?;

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
            kind: expected_kind,
            identity,
            file_size,
        })
    }

    /// Inspect a directory without following reparse points and return its stable kernel identity.
    /// The handle is closed immediately so normal renames inside the directory are never blocked.
    pub fn inspect_dir_identity(
        path: &Path,
    ) -> Result<WindowsInspectedObject, WindowsIdentityError> {
        let handle = open_raw_no_reparse(path, FILE_READ_ATTRIBUTES)?;
        inspect_handle_raw(handle.0, WindowsObjectKind::Directory)
    }

    /// Inspect a regular file without following reparse points and return its stable kernel identity.
    pub fn inspect_regular_file_identity(
        path: &Path,
    ) -> Result<WindowsInspectedObject, WindowsIdentityError> {
        let handle = open_raw_no_reparse(path, FILE_READ_ATTRIBUTES)?;
        inspect_handle_raw(handle.0, WindowsObjectKind::RegularFile)
    }

    /// Inspect an already-open regular `File` handle (must have `FILE_READ_ATTRIBUTES` or
    /// `GENERIC_READ` access) and return its verified non-reparse kernel identity.
    pub fn inspect_file_handle_identity(
        file: &File,
    ) -> Result<WindowsInspectedObject, WindowsIdentityError> {
        inspect_handle_raw(file.as_raw_handle(), WindowsObjectKind::RegularFile)
    }

    /// Re-open `path` without following reparse points and verify it is still the exact directory
    /// identified by `expected`.
    pub fn verify_dir_identity(
        path: &Path,
        expected: WindowsFileIdentity,
    ) -> Result<(), WindowsIdentityError> {
        let inspected = inspect_dir_identity(path)?;
        verify_identity_matches(expected, inspected.identity)
    }

    /// Re-open `path` without following reparse points and verify it is still the exact regular
    /// file identified by `expected`.
    pub fn verify_regular_file_identity(
        path: &Path,
        expected: WindowsFileIdentity,
    ) -> Result<(), WindowsIdentityError> {
        let inspected = inspect_regular_file_identity(path)?;
        verify_identity_matches(expected, inspected.identity)
    }

    /// Open a regular file for reading without following reparse points, verifying on the open
    /// handle that it is a non-reparse disk file and returning both the `File` and its identity.
    pub fn open_regular_file_no_reparse(
        path: &Path,
    ) -> Result<(File, WindowsInspectedObject), WindowsIdentityError> {
        let handle = open_raw_no_reparse(path, GENERIC_READ)?;
        let inspected = inspect_handle_raw(handle.0, WindowsObjectKind::RegularFile)?;
        Ok((handle.into_file(), inspected))
    }

    fn delete_handle_if_verified(
        path: &Path,
        expected_kind: WindowsObjectKind,
        expected_identity: Option<WindowsFileIdentity>,
    ) -> Result<bool, WindowsIdentityError> {
        let handle = match open_raw_no_reparse(path, DELETE_ACCESS | FILE_READ_ATTRIBUTES) {
            Ok(h) => h,
            Err(WindowsIdentityError::NotFound) => return Ok(false),
            Err(err) => return Err(err),
        };
        let inspected = inspect_handle_raw(handle.0, expected_kind)?;
        if let Some(expected) = expected_identity {
            verify_identity_matches(expected, inspected.identity)?;
        }
        let mut disp = FileDispositionInfo { delete_file: 1 };
        let ok = unsafe {
            SetFileInformationByHandle(
                handle.0,
                FILE_DISPOSITION_INFO_CLASS,
                (&raw mut disp).cast::<c_void>(),
                std::mem::size_of::<FileDispositionInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err(WindowsIdentityError::Io(io::Error::last_os_error()));
        }
        Ok(true)
    }

    /// Remove a non-reparse regular file using a handle-pinned `FileDispositionInfo` delete,
    /// refusing reparse points, directories, and (when `expected` is `Some`) any identity mismatch.
    /// Returns `Ok(false)` if the path does not exist.
    pub fn remove_regular_file_if_identity_matches(
        path: &Path,
        expected: Option<WindowsFileIdentity>,
    ) -> Result<bool, WindowsIdentityError> {
        delete_handle_if_verified(path, WindowsObjectKind::RegularFile, expected)
    }

    /// Remove an empty non-reparse directory using a handle-pinned `FileDispositionInfo` delete
    /// strictly when its kernel identity matches `expected`.
    /// Returns `Ok(false)` if the path does not exist.
    pub fn remove_empty_dir_if_identity_matches(
        path: &Path,
        expected: WindowsFileIdentity,
    ) -> Result<bool, WindowsIdentityError> {
        delete_handle_if_verified(path, WindowsObjectKind::Directory, Some(expected))
    }
}

#[cfg(windows)]
pub use native::{
    inspect_dir_identity, inspect_file_handle_identity, inspect_regular_file_identity,
    open_regular_file_no_reparse, remove_empty_dir_if_identity_matches,
    remove_regular_file_if_identity_matches, verify_dir_identity, verify_regular_file_identity,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructs_identities_and_rejects_all_zero_or_mismatched_identities() {
        assert_eq!(WindowsFileIdentity::from_file_id_128(0, [0u8; 16]), None);
        assert_eq!(WindowsFileIdentity::from_file_index_64(0, 0, 0), None);

        let id128 = WindowsFileIdentity::from_file_id_128(
            0x0102_0304_0506_0708,
            [1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0],
        )
        .expect("non-zero 128-bit identity");
        assert_eq!(id128.kind, WindowsFileIdKind::FileId128);
        assert_eq!(id128.volume_serial, 0x0102_0304_0506_0708);
        assert_eq!(id128.file_id_lo, 1);
        assert_eq!(id128.file_id_hi, 2);

        let id64 = WindowsFileIdentity::from_file_index_64(0x1234_5678, 0x0000_0003, 0x0000_0004)
            .expect("non-zero 64-bit identity");
        assert_eq!(id64.kind, WindowsFileIdKind::FileIndex64);
        assert_eq!(id64.volume_serial, 0x1234_5678);
        assert_eq!(id64.file_id_lo, (3u64 << 32) | 4u64);
        assert_eq!(id64.file_id_hi, 0);

        // Same numeric volume/low bits across different API kinds must never collide.
        let id128_same_lo = WindowsFileIdentity::from_file_id_128(
            0x1234_5678,
            [4, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        )
        .unwrap();
        assert!(verify_identity_matches(id64, id64).is_ok());
        assert!(matches!(
            verify_identity_matches(id64, id128_same_lo),
            Err(WindowsIdentityError::IdentityMismatch { .. })
        ));
    }

    #[test]
    fn handle_attribute_validation_rejects_reparse_points_wrong_kind_and_non_disk_handles() {
        assert!(
            validate_windows_handle_attributes(
                WindowsObjectKind::Directory,
                WIN32_FILE_ATTRIBUTE_DIRECTORY,
                WIN32_FILE_TYPE_DISK,
            )
            .is_ok()
        );
        assert!(
            validate_windows_handle_attributes(
                WindowsObjectKind::RegularFile,
                0x0000_0080, // FILE_ATTRIBUTE_NORMAL
                WIN32_FILE_TYPE_DISK,
            )
            .is_ok()
        );

        // Symlink / junction / mount point rejected regardless of expected kind.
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

        // Directory vs regular file mismatch rejected.
        assert!(matches!(
            validate_windows_handle_attributes(
                WindowsObjectKind::Directory,
                0x0000_0080,
                WIN32_FILE_TYPE_DISK,
            ),
            Err(WindowsIdentityError::WrongObjectKind {
                expected: WindowsObjectKind::Directory,
                ..
            })
        ));
        assert!(matches!(
            validate_windows_handle_attributes(
                WindowsObjectKind::RegularFile,
                WIN32_FILE_ATTRIBUTE_DIRECTORY,
                WIN32_FILE_TYPE_DISK,
            ),
            Err(WindowsIdentityError::WrongObjectKind {
                expected: WindowsObjectKind::RegularFile,
                ..
            })
        ));

        // Non-disk handles (char device / pipe / unknown) rejected fail-closed.
        for bad_type in [0x0000u32, 0x0002u32, 0x0003u32] {
            assert!(matches!(
                validate_windows_handle_attributes(
                    WindowsObjectKind::RegularFile,
                    0x0000_0080,
                    bad_type,
                ),
                Err(WindowsIdentityError::WrongObjectKind { .. })
            ));
            assert!(matches!(
                validate_windows_handle_attributes(
                    WindowsObjectKind::Directory,
                    WIN32_FILE_ATTRIBUTE_DIRECTORY,
                    bad_type,
                ),
                Err(WindowsIdentityError::WrongObjectKind { .. })
            ));
        }
    }

    #[test]
    fn open_flags_and_fallback_error_classification_match_win32_contract() {
        assert_eq!(WIN32_FULL_SHARE_MODE, 0x0000_0007);
        assert_eq!(WIN32_INSPECT_OPEN_FLAGS, 0x0220_0000);

        assert!(is_file_id_info_fallback_error(1));
        assert!(is_file_id_info_fallback_error(50));
        assert!(is_file_id_info_fallback_error(87));
        assert!(!is_file_id_info_fallback_error(5));
        assert!(!is_file_id_info_fallback_error(32));
        assert!(!is_file_id_info_fallback_error(0));
    }

    #[cfg(windows)]
    mod windows_native_tests {
        use super::*;
        use std::fs;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

        struct ScratchDir(PathBuf);

        impl ScratchDir {
            fn new(tag: &str) -> Self {
                let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir()
                    .join(format!("patmat-win-id-{tag}-{}-{seq}", std::process::id()));
                let _ = fs::remove_dir_all(&path);
                fs::create_dir_all(&path).expect("create scratch dir");
                Self(path)
            }
        }

        impl Drop for ScratchDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn native_windows_identity_survives_child_rename_and_rejects_replacement() {
            let scratch = ScratchDir::new("rename");
            let cred_dir = scratch.0.join("credentials");
            fs::create_dir(&cred_dir).unwrap();

            let dir_info = inspect_dir_identity(&cred_dir).unwrap();
            let tok = cred_dir.join("client.token");
            let prev = cred_dir.join(".client.prev");
            fs::write(&tok, "token-v1\n").unwrap();
            let file_info = inspect_regular_file_identity(&tok).unwrap();

            // Child rename inside directory updates NTFS mtime but preserves dir & file identity.
            fs::rename(&tok, &prev).unwrap();
            verify_dir_identity(&cred_dir, dir_info.identity).unwrap();
            verify_regular_file_identity(&prev, file_info.identity).unwrap();

            // Replacing backup file with a brand-new file changes identity.
            fs::remove_file(&prev).unwrap();
            fs::write(&prev, "replacement\n").unwrap();
            assert!(matches!(
                verify_regular_file_identity(&prev, file_info.identity),
                Err(WindowsIdentityError::IdentityMismatch { .. })
            ));
            assert!(matches!(
                remove_regular_file_if_identity_matches(&prev, Some(file_info.identity)),
                Err(WindowsIdentityError::IdentityMismatch { .. })
            ));
            assert!(
                prev.exists(),
                "mismatched replacement file must not be deleted"
            );

            // Handle-pinned delete removes the file when identity matches.
            let new_info = inspect_regular_file_identity(&prev).unwrap();
            assert!(
                remove_regular_file_if_identity_matches(&prev, Some(new_info.identity)).unwrap()
            );
            assert!(!prev.exists());

            // Replacing directory changes directory identity.
            let moved = scratch.0.join("credentials-old");
            fs::rename(&cred_dir, &moved).unwrap();
            fs::create_dir(&cred_dir).unwrap();
            assert!(matches!(
                verify_dir_identity(&cred_dir, dir_info.identity),
                Err(WindowsIdentityError::IdentityMismatch { .. })
            ));
            let replacement_dir = inspect_dir_identity(&cred_dir).unwrap();
            assert!(
                remove_empty_dir_if_identity_matches(&cred_dir, replacement_dir.identity).unwrap()
            );
            assert!(!cred_dir.exists());
        }
    }
}
