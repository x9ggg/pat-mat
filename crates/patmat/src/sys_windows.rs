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

use patmat_core::ids::hex;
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
// Native Win32 FFI implementations (compiled strictly on `#[cfg(windows)]`)
// =============================================================================

#[cfg(windows)]
mod native {
    use super::*;
    use std::ffi::c_void;
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::ptr;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};

    use patmat_core::error::{ErrorCode, PatmatError};
    use patmat_core::windows_file_identity::{
        inspect_dir_identity, inspect_file_handle_identity, remove_empty_dir_if_identity_matches,
        remove_regular_file_if_identity_matches, verify_dir_identity, verify_regular_file_identity,
    };

    pub(crate) const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;
    pub(crate) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const FILE_GENERIC_WRITE_NO_OVERWRITE: u32 = 0x0012_0114;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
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
        fn GetFileType(h_file: *mut c_void) -> u32;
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

    /// Allocate a self-relative Windows `SECURITY_DESCRIPTOR` with a protected owner-only DACL
    /// for the current user (`D:P(A;;GA;;;{sid})(A;;GA;;;SY)`).
    pub(crate) fn allocate_owner_only_sd() -> Result<LocalAllocBuf, PatmatError> {
        let sid = current_user_sid()?;
        let sddl = build_owner_only_sddl(&sid)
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

    /// Apply a protected owner-only DACL (`D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)`) to a file or dir.
    pub fn apply_owner_only_dacl(path: &Path) -> Result<(), PatmatError> {
        let sd = allocate_owner_only_sd()?;
        let mut dacl_present: i32 = 0;
        let mut dacl: *mut c_void = ptr::null_mut();
        let mut dacl_defaulted: i32 = 0;
        if unsafe {
            GetSecurityDescriptorDacl(
                sd.0,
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
            .with_stage("security"));
        }
        let wide_path = path_to_wide_null(path);
        let rc = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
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

    /// Return `true` if `path` is a Windows symlink, junction, or mount point reparse point.
    pub fn is_reparse_point(path: &Path) -> io::Result<bool> {
        let meta = fs::symlink_metadata(path)?;
        Ok(meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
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

        let expected_sid = current_user_sid()?;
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
        let wide = path_to_wide_null(path);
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
        let wide = path_to_wide_null(path);
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE | FILE_READ_ATTRIBUTES,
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

    /// Ensure a private Windows directory exists, is not a reparse point, and has a protected
    /// owner-only DACL.
    pub fn ensure_private_dir_windows(path: &Path) -> Result<(), PatmatError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("refusing symlink/reparse directory {}", path.display()),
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
                verify_owner_only_path(path, "daemon")
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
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
                match create_private_dir_new_windows(path) {
                    Ok(()) => {
                        let created = inspect_dir_identity(path).map_err(|err| {
                            PatmatError::new(
                                ErrorCode::DaemonUnavailable,
                                format!(
                                    "cannot verify newly created directory {}: {err}",
                                    path.display()
                                ),
                            )
                            .with_stage("daemon")
                        })?;
                        let protect_res = apply_owner_only_dacl(path)
                            .and_then(|()| verify_owner_only_path(path, "daemon"))
                            .and_then(|()| {
                                verify_dir_identity(path, created.identity).map_err(|err| {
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
                            let _ = remove_empty_dir_if_identity_matches(path, created.identity);
                            return Err(err);
                        }
                        Ok(())
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        verify_owner_only_path(path, "daemon")
                    }
                    Err(e) => Err(PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!("failed to create directory {}: {e}", path.display()),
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
        let file = if create_new && !read && write && !append {
            create_private_file_new_windows(path)?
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
            let mut opts = OpenOptions::new();
            opts.read(read)
                .write(write)
                .create(create)
                .create_new(create_new)
                .append(append)
                .access_mode(access_mode)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            opts.open(path)?
        };
        let inspected = inspect_file_handle_identity(&file)
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
        if (!existed || create_new) && (write || append) {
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
    create_private_dir_new_windows, create_private_file_new_windows, current_logon_session_id,
    current_user_sid, effective_uid, ensure_private_dir_windows, install_ctrl_c_handler,
    is_pid_alive_windows, is_reparse_point, open_private_file_windows, query_process_command_line,
    query_process_creation_and_ppid, query_process_executable_path, query_process_session_id,
    query_process_user_sid, replace_file_atomic_windows, stdin_is_console_tty,
    verify_existing_private_dir_windows, verify_owner_only_path,
    verify_private_regular_file_windows,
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

        // Injection / invalid SID rejected
        assert!(build_owner_only_sddl("S-1-5-21-1)(A;;GA;;;WD").is_err());
        assert!(build_owner_only_sddl("S-1-1-0").is_err());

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
}
