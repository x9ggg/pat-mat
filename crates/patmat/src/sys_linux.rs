//! Linux kernel process inspection (`/proc/<pid>/stat`, `/proc/<pid>/status`, `/proc/<pid>/exe`,
//! `/proc/<pid>/cmdline`), controlling TTY verification, `SO_PEERCRED` validation, and
//! kernel-verified CLI caller-instance binding (Issue #50; ADR 0005, Q22, Q28).
//!
//! All `/proc` parsing and binding policy logic accepts an explicit `proc_root` so it compiles and
//! is deterministically tested on every host (macOS, Linux x64, Linux arm64) while Linux runtime
//! entrypoints read directly from `/proc`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::fs;
use std::path::{Component, Path, PathBuf};

use patmat_core::error::{ErrorCode, PatmatError};

use crate::manage::CliProcessBinding;
use crate::sys::PeerCreds;

/// Maximum bytes read from a single `/proc/<pid>/stat`, `status`, or `cmdline` file.
const MAX_PROC_FILE_BYTES: usize = 64 * 1024;

/// Parsed kernel fields from `/proc/<pid>/stat`.
#[allow(dead_code)] // All kernel stat fields are parsed and verified by unit tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxProcStat {
    pub pid: i32,
    pub comm: String,
    pub state: char,
    pub ppid: i32,
    pub pgrp: i32,
    pub session: i32,
    pub tty_nr: i32,
    pub tpgid: i32,
    /// Process start time in kernel clock ticks since boot (field 22).
    pub start_time_ticks: u64,
}

impl LinuxProcStat {
    /// Returns `true` when the kernel process state represents a zombie or dead task.
    pub fn is_zombie_or_dead(&self) -> bool {
        matches!(self.state, 'Z' | 'X' | 'x')
    }
}

/// Real, effective, saved-set, and filesystem UIDs parsed from `/proc/<pid>/status` `Uid:` line.
#[allow(dead_code)] // Saved and filesystem UIDs are parsed for diagnostics and unit tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxProcUids {
    pub real: u32,
    pub effective: u32,
    pub saved: u32,
    pub fs: u32,
}

impl LinuxProcUids {
    /// True iff BOTH real and effective UID match `expected_uid` and are valid mapped UIDs.
    pub fn matches_expected(self, expected_uid: u32) -> bool {
        expected_uid != u32::MAX && self.real == expected_uid && self.effective == expected_uid
    }
}

/// Complete kernel-inspected snapshot of one Linux process from `/proc/<pid>/*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxProcSnapshot {
    pub stat: LinuxProcStat,
    pub uids: LinuxProcUids,
    pub start_time_us: u64,
    pub canonical_executable: PathBuf,
}

/// Query Linux kernel clock ticks per second (`sysconf(_SC_CLK_TCK)`), falling back to 100 Hz
/// (`USER_HZ`) if unavailable.
#[cfg(target_os = "linux")]
pub fn linux_clk_tck() -> u64 {
    let raw = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if raw > 0 { raw as u64 } else { 100 }
}

/// Convert Linux `/proc/<pid>/stat` `starttime` ticks into a strictly positive monotonic
/// microsecond-scale timestamp using `clk_tck`. Returns `None` on invalid inputs (`0`).
pub fn ticks_to_us(ticks: u64, clk_tck: u64) -> Option<u64> {
    if ticks == 0 || clk_tck == 0 {
        return None;
    }
    let us = (u128::from(ticks).saturating_mul(1_000_000)) / u128::from(clk_tck);
    let clamped = us.min(u128::from(u64::MAX)) as u64;
    Some(clamped.max(1))
}

/// Parse `/proc/<pid>/stat` safely even when `(comm)` contains spaces, newlines, or embedded `)`.
pub fn parse_proc_stat(raw: &str) -> Result<LinuxProcStat, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty /proc/<pid>/stat".to_string());
    }
    let lparen = trimmed
        .find('(')
        .ok_or_else(|| "missing '(' in /proc/<pid>/stat".to_string())?;
    let rparen = trimmed
        .rfind(')')
        .ok_or_else(|| "missing ')' in /proc/<pid>/stat".to_string())?;
    if rparen <= lparen {
        return Err("malformed (comm) delimiters in /proc/<pid>/stat".to_string());
    }
    let pid_str = trimmed[..lparen].trim();
    let pid = pid_str
        .parse::<i32>()
        .map_err(|_| format!("invalid pid '{pid_str}' in /proc/<pid>/stat"))?;
    if pid <= 0 {
        return Err(format!("non-positive pid {pid} in /proc/<pid>/stat"));
    }
    let comm = trimmed[lparen + 1..rparen].to_string();
    let rest = trimmed
        .get(rparen + 1..)
        .map(str::trim_start)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "truncated fields after (comm) in /proc/<pid>/stat".to_string())?;

    let fields: Vec<&str> = rest.split_whitespace().collect();
    // Fields after `(comm)`:
    // 0: state (3), 1: ppid (4), 2: pgrp (5), 3: session (6), 4: tty_nr (7), 5: tpgid (8),
    // ..., 19: starttime (22).
    if fields.len() < 20 {
        return Err(format!(
            "truncated /proc/{pid}/stat: found {} post-comm fields, expected >= 20",
            fields.len()
        ));
    }
    let state_str = fields[0];
    if state_str.len() != 1 {
        return Err(format!("invalid process state '{state_str}'"));
    }
    let state = state_str.chars().next().unwrap();
    let ppid = fields[1]
        .parse::<i32>()
        .map_err(|_| format!("invalid ppid '{}'", fields[1]))?;
    let pgrp = fields[2]
        .parse::<i32>()
        .map_err(|_| format!("invalid pgrp '{}'", fields[2]))?;
    let session = fields[3]
        .parse::<i32>()
        .map_err(|_| format!("invalid session '{}'", fields[3]))?;
    let tty_nr = fields[4]
        .parse::<i32>()
        .map_err(|_| format!("invalid tty_nr '{}'", fields[4]))?;
    let tpgid = fields[5]
        .parse::<i32>()
        .map_err(|_| format!("invalid tpgid '{}'", fields[5]))?;
    let start_time_ticks = fields[19]
        .parse::<u64>()
        .map_err(|_| format!("invalid starttime '{}'", fields[19]))?;

    Ok(LinuxProcStat {
        pid,
        comm,
        state,
        ppid,
        pgrp,
        session,
        tty_nr,
        tpgid,
        start_time_ticks,
    })
}

/// Parse the `Uid:` line from `/proc/<pid>/status`.
pub fn parse_proc_status_uids(raw: &str) -> Result<LinuxProcUids, String> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() < 4 {
                return Err("malformed Uid line in /proc/<pid>/status".to_string());
            }
            let real = parts[0]
                .parse::<u32>()
                .map_err(|_| format!("invalid real uid '{}'", parts[0]))?;
            let effective = parts[1]
                .parse::<u32>()
                .map_err(|_| format!("invalid effective uid '{}'", parts[1]))?;
            let saved = parts[2]
                .parse::<u32>()
                .map_err(|_| format!("invalid saved uid '{}'", parts[2]))?;
            let fs_uid = parts[3]
                .parse::<u32>()
                .map_err(|_| format!("invalid fs uid '{}'", parts[3]))?;
            return Ok(LinuxProcUids {
                real,
                effective,
                saved,
                fs: fs_uid,
            });
        }
    }
    Err("missing Uid: line in /proc/<pid>/status".to_string())
}

/// Parse NUL-separated `/proc/<pid>/cmdline` safely without panicking on invalid UTF-8.
#[allow(dead_code)] // Used by Linux process inspection and cross-host unit tests.
pub fn parse_proc_cmdline(raw: &[u8]) -> Vec<String> {
    let bounded = &raw[..raw.len().min(MAX_PROC_FILE_BYTES)];
    let mut trimmed = bounded;
    while trimmed.last() == Some(&0) {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(|&b| b == 0)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// Decode a Linux `/proc/<pid>/stat` `tty_nr` integer into `(major, minor)` device numbers.
/// Returns `None` when `tty_nr <= 0` (process has no controlling terminal).
pub fn decode_linux_tty_nr(tty_nr: i32) -> Option<(u32, u32)> {
    if tty_nr <= 0 {
        return None;
    }
    let v = tty_nr as u32;
    let major = (v >> 8) & 0xfff;
    let minor = (v & 0xff) | ((v >> 12) & 0xfff00);
    if major == 0 {
        return None;
    }
    Some((major, minor))
}

/// Validate a client-reported controlling TTY device path on Linux (strictly `/dev/...`, no
/// traversal, no NUL bytes).
pub fn validate_linux_tty_path(tty_path: &str) -> Result<String, String> {
    let trimmed = tty_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("client has no interactive controlling terminal (/dev/tty)".to_string());
    }
    let p = Path::new(trimmed);
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(format!("invalid controlling TTY path '{trimmed}'"));
    }
    let allowed = trimmed == "/dev/tty"
        || trimmed == "/dev/console"
        || trimmed.starts_with("/dev/pts/")
        || trimmed.starts_with("/dev/tty");
    if !allowed {
        return Err(format!(
            "controlling TTY path '{trimmed}' is not a valid Linux terminal device"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate an executable target resolved from `/proc/<pid>/exe`.
/// Rejects empty, relative, traversal, and unlinked (` (deleted)`) binaries fail-closed.
pub fn validate_linux_exe_path(raw_target: &Path) -> Result<PathBuf, String> {
    let raw_str = raw_target
        .to_str()
        .ok_or_else(|| "executable path is not valid UTF-8".to_string())?;
    if raw_str.is_empty() || raw_str.contains('\0') {
        return Err("empty executable path".to_string());
    }
    if raw_str.ends_with(" (deleted)") {
        return Err(format!(
            "refusing deleted/unlinked process executable '{raw_str}'"
        ));
    }
    if !raw_target.is_absolute()
        || raw_target
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(format!(
            "executable path '{raw_str}' is not a clean absolute path"
        ));
    }
    Ok(raw_target.to_path_buf())
}

/// Validate raw Linux `SO_PEERCRED` values (`ucred.{uid, gid, pid}`) against `expected_uid`.
///
/// Rejects unmapped UIDs (`u32::MAX`) and cross-user UIDs fail-closed (`ErrorCode::AuthDenied`).
pub fn validate_linux_peer_cred(
    uid: u32,
    gid: u32,
    pid: i32,
    expected_uid: u32,
) -> Result<PeerCreds, PatmatError> {
    if uid == u32::MAX || expected_uid == u32::MAX {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "IPC peer reported invalid/unmapped UID from SO_PEERCRED",
        )
        .with_stage("ipc"));
    }
    if uid != expected_uid {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("IPC peer uid {uid} does not match expected uid {expected_uid}"),
        )
        .with_stage("ipc"));
    }
    Ok(PeerCreds {
        uid,
        gid,
        pid: (pid > 0).then_some(pid as u32),
    })
}

fn read_proc_text_bounded(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if bytes.len() > MAX_PROC_FILE_BYTES {
        return Err(format!("{} exceeds max proc file size", path.display()));
    }
    String::from_utf8(bytes).map_err(|e| format!("{} is not valid UTF-8: {e}", path.display()))
}

/// Read `<proc_root>/<pid>/stat` and confirm the process is live and has a controlling TTY.
pub fn peer_has_controlling_tty_in_proc_root(proc_root: &Path, pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let stat_path = proc_root.join(pid.to_string()).join("stat");
    let Ok(raw) = read_proc_text_bounded(&stat_path) else {
        return false;
    };
    let Ok(stat) = parse_proc_stat(&raw) else {
        return false;
    };
    stat.pid as u32 == pid
        && !stat.is_zombie_or_dead()
        && decode_linux_tty_nr(stat.tty_nr).is_some()
}

/// Resolve and validate `<proc_root>/<pid>/exe` (rejecting `(deleted)` executables).
pub fn process_executable_path_in_proc_root(proc_root: &Path, pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let exe_link = proc_root.join(pid.to_string()).join("exe");
    let raw_target = fs::read_link(&exe_link).ok()?;
    let clean = validate_linux_exe_path(&raw_target).ok()?;
    let canon = fs::canonicalize(&clean).unwrap_or(clean);
    let canon_clean = validate_linux_exe_path(&canon).ok()?;
    Some(canon_clean.to_string_lossy().into_owned())
}

/// Read a full verified snapshot (`stat`, `status`, `exe`) for `pid` under `proc_root`.
pub fn read_linux_proc_snapshot_in(
    proc_root: &Path,
    pid: u32,
    clk_tck: u64,
) -> Result<LinuxProcSnapshot, String> {
    if pid == 0 {
        return Err("pid 0 is invalid".to_string());
    }
    let pid_dir = proc_root.join(pid.to_string());
    let stat_raw = read_proc_text_bounded(&pid_dir.join("stat"))?;
    let stat = parse_proc_stat(&stat_raw)?;
    if stat.pid as u32 != pid {
        return Err(format!(
            "proc stat pid mismatch: expected {pid}, got {}",
            stat.pid
        ));
    }
    if stat.is_zombie_or_dead() {
        return Err(format!("process {pid} is zombie or dead ({})", stat.state));
    }
    let start_time_us = ticks_to_us(stat.start_time_ticks, clk_tck)
        .ok_or_else(|| format!("process {pid} has invalid start time"))?;

    let status_raw = read_proc_text_bounded(&pid_dir.join("status"))?;
    let uids = parse_proc_status_uids(&status_raw)?;

    let raw_exe = fs::read_link(pid_dir.join("exe"))
        .map_err(|e| format!("unable to readlink /proc/{pid}/exe: {e}"))?;
    let clean_exe = validate_linux_exe_path(&raw_exe)?;
    let canon_exe = fs::canonicalize(&clean_exe).unwrap_or(clean_exe);
    let canonical_executable = validate_linux_exe_path(&canon_exe)?;

    // Re-read `/proc/<pid>/stat` to detect PID reuse or exit during inspection.
    let stat_after_raw = read_proc_text_bounded(&pid_dir.join("stat"))?;
    let stat_after = parse_proc_stat(&stat_after_raw)?;
    if stat_after.pid != stat.pid
        || stat_after.ppid != stat.ppid
        || stat_after.start_time_ticks != stat.start_time_ticks
        || stat_after.tty_nr != stat.tty_nr
        || stat_after.is_zombie_or_dead()
    {
        return Err(format!(
            "process {pid} changed identity or exited mid-inspection"
        ));
    }

    Ok(LinuxProcSnapshot {
        stat,
        uids,
        start_time_us,
        canonical_executable,
    })
}

/// Derive a kernel-verified Linux CLI caller-instance binding for `peer_pid` using `proc_root`.
///
/// Binds strictly to `(parent_pid, parent_start_time_us, parent_tty_nr, parent_canonical_exe)` so:
/// - copying environment variables to another terminal fails (`bound_pid` / `tty_nr` mismatch),
/// - spawning a child process or subshell fails (`peer.ppid != bound_pid`),
/// - reopening a shell in the same terminal/pane fails (`bound_pid` / `start_time_us` mismatch),
/// - unlinked/replaced executables or reparented (`ppid <= 1`) processes fail closed and fall back
///   to per-operation local user authentication.
pub fn inspect_cli_binding_in_proc_root(
    proc_root: &Path,
    peer_pid: Option<u32>,
    expected_uid: u32,
    clk_tck: u64,
    client_tty_path: Option<&str>,
    require_tty_path: bool,
) -> Result<CliProcessBinding, String> {
    let bound_tty = if require_tty_path {
        let raw = client_tty_path.ok_or_else(|| {
            "client has no interactive controlling terminal (/dev/tty)".to_string()
        })?;
        Some(validate_linux_tty_path(raw)?)
    } else if let Some(raw) = client_tty_path.filter(|s| !s.trim().is_empty()) {
        Some(validate_linux_tty_path(raw)?)
    } else {
        None
    };

    let peer_pid =
        peer_pid.ok_or_else(|| "missing kernel IPC peer PID (SO_PEERCRED)".to_string())?;
    if peer_pid <= 1 {
        return Err("invalid IPC peer PID".to_string());
    }

    let peer = read_linux_proc_snapshot_in(proc_root, peer_pid, clk_tck)?;
    if !peer.uids.matches_expected(expected_uid) {
        return Err("peer UID mismatch".to_string());
    }
    if decode_linux_tty_nr(peer.stat.tty_nr).is_none() {
        return Err("peer has no controlling interactive terminal (/dev/tty)".to_string());
    }

    let parent_pid_i32 = peer.stat.ppid;
    if parent_pid_i32 <= 1 || parent_pid_i32 as u32 == peer_pid {
        return Err("invoking CLI has no verifiable parent instance (ppid <= 1)".to_string());
    }
    let parent_pid = parent_pid_i32 as u32;

    let parent = read_linux_proc_snapshot_in(proc_root, parent_pid, clk_tck)?;
    if !parent.uids.matches_expected(expected_uid) {
        return Err("parent CLI process is owned by a different user".to_string());
    }
    if parent.stat.tty_nr != peer.stat.tty_nr {
        return Err("parent CLI process does not share the same controlling TTY".to_string());
    }
    if parent.stat.start_time_ticks > peer.stat.start_time_ticks {
        return Err("detected process start-time inversion (possible PID reuse)".to_string());
    }

    // On real Linux `/proc`, when an explicit `/dev/pts/*` or `/dev/tty*` (not generic `/dev/tty`)
    // was supplied by the client, verify the device node's `st_rdev` matches the kernel `tty_nr`.
    #[cfg(target_os = "linux")]
    if proc_root == Path::new("/proc") {
        if let Some(ref tty_str) = bound_tty {
            if tty_str != "/dev/tty" {
                use std::os::unix::fs::{FileTypeExt, MetadataExt};
                let meta = fs::symlink_metadata(tty_str)
                    .map_err(|e| format!("cannot stat controlling TTY '{tty_str}': {e}"))?;
                if meta.file_type().is_symlink() || !meta.file_type().is_char_device() {
                    return Err(format!(
                        "controlling TTY '{tty_str}' is not a character device"
                    ));
                }
                if meta.rdev() as i32 != peer.stat.tty_nr {
                    return Err(format!(
                        "controlling TTY '{tty_str}' does not match kernel peer tty_nr"
                    ));
                }
            }
        }
    }

    Ok(CliProcessBinding {
        bound_pid: parent_pid,
        bound_start_time_us: parent.start_time_us,
        bound_tdev: parent.stat.tty_nr as u32,
        bound_executable: parent.canonical_executable,
        bound_tty,
    })
}

/// Verify via `<proc_root>/<bound_pid>/*` that the bound CLI instance is still alive with the
/// exact same `(pid, start_time_us, tty_nr, canonical_executable)` and matching UID.
pub fn is_bound_process_alive_in_proc_root(
    proc_root: &Path,
    binding: &CliProcessBinding,
    expected_uid: u32,
    clk_tck: u64,
) -> bool {
    let Ok(snap) = read_linux_proc_snapshot_in(proc_root, binding.bound_pid, clk_tck) else {
        return false;
    };
    if !snap.uids.matches_expected(expected_uid) {
        return false;
    }
    if snap.start_time_us != binding.bound_start_time_us {
        return false;
    }
    if decode_linux_tty_nr(snap.stat.tty_nr).is_none()
        || (snap.stat.tty_nr as u32) != binding.bound_tdev
    {
        return false;
    }
    snap.canonical_executable == binding.bound_executable
}

// ---------------------------------------------------------------------------
// Native Linux `/proc` wrappers used directly by `manage.rs` on Linux targets.
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub fn peer_has_controlling_tty(pid: u32) -> bool {
    peer_has_controlling_tty_in_proc_root(Path::new("/proc"), pid)
}

#[cfg(target_os = "linux")]
pub fn process_executable_path(pid: i32) -> Option<String> {
    process_executable_path_in_proc_root(Path::new("/proc"), pid)
}

#[cfg(target_os = "linux")]
pub fn inspect_cli_process_binding_from_kernel(
    peer_pid: Option<u32>,
    expected_uid: u32,
) -> Result<CliProcessBinding, String> {
    inspect_cli_binding_in_proc_root(
        Path::new("/proc"),
        peer_pid,
        expected_uid,
        linux_clk_tck(),
        None,
        false,
    )
}

#[cfg(target_os = "linux")]
pub fn inspect_cli_process_binding(
    peer_pid: Option<u32>,
    expected_uid: u32,
    client_tty_path: Option<&str>,
) -> Result<CliProcessBinding, String> {
    inspect_cli_binding_in_proc_root(
        Path::new("/proc"),
        peer_pid,
        expected_uid,
        linux_clk_tck(),
        client_tty_path,
        true,
    )
}

#[cfg(target_os = "linux")]
pub fn is_bound_process_alive(binding: &CliProcessBinding, expected_uid: u32) -> bool {
    is_bound_process_alive_in_proc_root(Path::new("/proc"), binding, expected_uid, linux_clk_tck())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn make_stat_line(
        pid: i32,
        comm: &str,
        state: char,
        ppid: i32,
        tty_nr: i32,
        start_ticks: u64,
    ) -> String {
        // Fields 1..22: pid (comm) state ppid pgrp session tty_nr tpgid flags minflt cminflt
        // majflt cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime
        format!(
            "{pid} ({comm}) {state} {ppid} {ppid} {ppid} {tty_nr} {ppid} 4194304 0 0 0 0 1 1 0 0 20 0 1 0 {start_ticks} 1000 100\n"
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn seed_proc_entry(
        proc_root: &Path,
        pid: u32,
        comm: &str,
        state: char,
        ppid: i32,
        tty_nr: i32,
        start_ticks: u64,
        uid: u32,
        exe_target: &Path,
    ) {
        let pdir = proc_root.join(pid.to_string());
        fs::create_dir_all(&pdir).unwrap();
        fs::write(
            pdir.join("stat"),
            make_stat_line(pid as i32, comm, state, ppid, tty_nr, start_ticks),
        )
        .unwrap();
        fs::write(
            pdir.join("status"),
            format!(
                "Name:\t{comm}\nState:\t{state} (sleeping)\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
            ),
        )
        .unwrap();
        let exe_link = pdir.join("exe");
        let _ = fs::remove_file(&exe_link);
        symlink(exe_target, &exe_link).unwrap();
    }

    #[test]
    fn parse_proc_stat_handles_spaces_and_nested_parens_in_comm() {
        // Linux allows arbitrary spaces and `)` inside `(comm)`.
        let tty_pts3 = (136 << 8) | 3; // major=136 (/dev/pts/*), minor=3
        let raw = make_stat_line(4242, "my (weird) cli ) tool", 'S', 1200, tty_pts3, 987_654);
        let stat = parse_proc_stat(&raw).unwrap();
        assert_eq!(stat.pid, 4242);
        assert_eq!(stat.comm, "my (weird) cli ) tool");
        assert_eq!(stat.state, 'S');
        assert_eq!(stat.ppid, 1200);
        assert_eq!(stat.tty_nr, tty_pts3);
        assert_eq!(stat.start_time_ticks, 987_654);
        assert_eq!(decode_linux_tty_nr(stat.tty_nr), Some((136, 3)));
        assert_eq!(decode_linux_tty_nr(0), None);
        assert_eq!(decode_linux_tty_nr(-1), None);
        assert_eq!(ticks_to_us(987_654, 100), Some(9_876_540_000));
        assert_eq!(ticks_to_us(0, 100), None);
        assert_eq!(ticks_to_us(100, 0), None);
    }

    #[test]
    fn parse_proc_status_and_cmdline_and_peercred_validate_strictly() {
        let uids = parse_proc_status_uids("Name:\tbash\nUid:\t1000\t1000\t1000\t1000\n").unwrap();
        assert!(uids.matches_expected(1000));
        assert!(!uids.matches_expected(1001));

        let setuid = parse_proc_status_uids("Uid:\t1000\t0\t0\t0\n").unwrap();
        assert!(
            !setuid.matches_expected(1000),
            "real/effective UID mismatch must fail closed"
        );

        assert_eq!(
            parse_proc_cmdline(b"/usr/bin/patmat-rs\0manage\0who\0"),
            vec!["/usr/bin/patmat-rs", "manage", "who"]
        );
        assert!(parse_proc_cmdline(b"").is_empty());

        let creds = validate_linux_peer_cred(1000, 1000, 5555, 1000).unwrap();
        assert_eq!(creds.uid, 1000);
        assert_eq!(creds.gid, 1000);
        assert_eq!(creds.pid, Some(5555));
        assert_eq!(
            validate_linux_peer_cred(1001, 1001, 5555, 1000)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        assert_eq!(
            validate_linux_peer_cred(u32::MAX, 1000, 5555, u32::MAX)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        // Cross-PID-namespace pid == 0 yields pid: None so management auth fails closed.
        let no_pid = validate_linux_peer_cred(1000, 1000, 0, 1000).unwrap();
        assert_eq!(no_pid.pid, None);
    }

    #[test]
    fn linux_caller_binding_prevents_env_copy_child_reopen_deleted_exe_and_pid_reuse() {
        let tmp = TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let bash_exe = bin_dir.join("bash");
        let patmat_exe = bin_dir.join("patmat-rs");
        let subshell_exe = bin_dir.join("sh");
        fs::write(&bash_exe, b"#!/bin/sh\n").unwrap();
        fs::write(&patmat_exe, b"elf").unwrap();
        fs::write(&subshell_exe, b"#!/bin/sh\n").unwrap();
        let canon_bash = fs::canonicalize(&bash_exe).unwrap();

        let tty_pts3 = (136 << 8) | 3;
        let tty_pts4 = (136 << 8) | 4;

        // Parent shell (PID 2000, started at tick 1000, pts/3) spawns patmat-rs (PID 3000, tick 1200, pts/3).
        seed_proc_entry(
            &proc_root, 2000, "bash", 'S', 1500, tty_pts3, 1000, 1000, &bash_exe,
        );
        seed_proc_entry(
            &proc_root,
            3000,
            "patmat-rs",
            'R',
            2000,
            tty_pts3,
            1200,
            1000,
            &patmat_exe,
        );

        assert!(peer_has_controlling_tty_in_proc_root(&proc_root, 3000));
        assert_eq!(
            process_executable_path_in_proc_root(&proc_root, 2000).as_deref(),
            Some(canon_bash.to_string_lossy().as_ref())
        );

        let bound = inspect_cli_binding_in_proc_root(
            &proc_root,
            Some(3000),
            1000,
            100,
            Some("/dev/pts/3"),
            true,
        )
        .unwrap();
        assert_eq!(bound.bound_pid, 2000);
        assert_eq!(bound.bound_start_time_us, 10_000_000);
        assert_eq!(bound.bound_tdev, tty_pts3 as u32);
        assert_eq!(bound.bound_executable, canon_bash);
        assert!(is_bound_process_alive_in_proc_root(
            &proc_root, &bound, 1000, 100
        ));

        // 1. Same parent spawns a second `patmat-rs` (PID 3001) -> matches exact same binding!
        seed_proc_entry(
            &proc_root,
            3001,
            "patmat-rs",
            'R',
            2000,
            tty_pts3,
            1250,
            1000,
            &patmat_exe,
        );
        let second =
            inspect_cli_binding_in_proc_root(&proc_root, Some(3001), 1000, 100, None, false)
                .unwrap();
        assert_eq!(second.bound_pid, bound.bound_pid);
        assert_eq!(second.bound_start_time_us, bound.bound_start_time_us);
        assert_eq!(second.bound_tdev, bound.bound_tdev);
        assert_eq!(second.bound_executable, bound.bound_executable);

        // 2. Child subshell (PID 2500 -> patmat-rs PID 3002) has different parent -> CANNOT inherit!
        seed_proc_entry(
            &proc_root,
            2500,
            "sh",
            'S',
            2000,
            tty_pts3,
            1300,
            1000,
            &subshell_exe,
        );
        seed_proc_entry(
            &proc_root,
            3002,
            "patmat-rs",
            'R',
            2500,
            tty_pts3,
            1310,
            1000,
            &patmat_exe,
        );
        let child_bind =
            inspect_cli_binding_in_proc_root(&proc_root, Some(3002), 1000, 100, None, false)
                .unwrap();
        assert_ne!(child_bind.bound_pid, bound.bound_pid);

        // 3. Copied environment in another terminal (pts/4, parent PID 2600) -> CANNOT inherit!
        seed_proc_entry(
            &proc_root, 2600, "bash", 'S', 1500, tty_pts4, 1400, 1000, &bash_exe,
        );
        seed_proc_entry(
            &proc_root,
            3003,
            "patmat-rs",
            'R',
            2600,
            tty_pts4,
            1410,
            1000,
            &patmat_exe,
        );
        let other_term = inspect_cli_binding_in_proc_root(
            &proc_root,
            Some(3003),
            1000,
            100,
            Some("/dev/pts/4"),
            true,
        )
        .unwrap();
        assert_ne!(other_term.bound_tdev, bound.bound_tdev);
        assert_ne!(other_term.bound_pid, bound.bound_pid);

        // 4. Same terminal reopened with reused PID 2000 (later start_time_ticks=2000) -> INVALIDATED!
        seed_proc_entry(
            &proc_root, 2000, "bash", 'S', 1500, tty_pts3, 2000, 1000, &bash_exe,
        );
        assert!(
            !is_bound_process_alive_in_proc_root(&proc_root, &bound, 1000, 100),
            "reopened shell reusing PID on same TTY MUST invalidate prior binding"
        );

        // 5. Zombie bound process -> NOT alive!
        seed_proc_entry(
            &proc_root, 2000, "bash", 'Z', 1500, tty_pts3, 1000, 1000, &bash_exe,
        );
        assert!(!is_bound_process_alive_in_proc_root(
            &proc_root, &bound, 1000, 100
        ));

        // 6. Unbindable cases fail closed (caller falls back to per-operation auth):
        //    (a) no controlling TTY (`tty_nr == 0`)
        seed_proc_entry(
            &proc_root,
            4000,
            "patmat-rs",
            'R',
            2000,
            0,
            1500,
            1000,
            &patmat_exe,
        );
        assert!(!peer_has_controlling_tty_in_proc_root(&proc_root, 4000));
        assert!(
            inspect_cli_binding_in_proc_root(
                &proc_root,
                Some(4000),
                1000,
                100,
                Some("/dev/tty"),
                true
            )
            .is_err()
        );

        //    (b) reparented to PID 1
        seed_proc_entry(
            &proc_root,
            4001,
            "patmat-rs",
            'R',
            1,
            tty_pts3,
            1500,
            1000,
            &patmat_exe,
        );
        assert!(
            inspect_cli_binding_in_proc_root(
                &proc_root,
                Some(4001),
                1000,
                100,
                Some("/dev/pts/3"),
                true
            )
            .is_err()
        );

        //    (c) parent start-time inversion (PID reuse race)
        seed_proc_entry(
            &proc_root, 2000, "bash", 'S', 1500, tty_pts3, 9999, 1000, &bash_exe,
        );
        seed_proc_entry(
            &proc_root,
            4002,
            "patmat-rs",
            'R',
            2000,
            tty_pts3,
            1500,
            1000,
            &patmat_exe,
        );
        assert!(
            inspect_cli_binding_in_proc_root(
                &proc_root,
                Some(4002),
                1000,
                100,
                Some("/dev/pts/3"),
                true
            )
            .is_err()
        );

        //    (d) deleted executable (` (deleted)`)
        let deleted_exe = bin_dir.join("bash (deleted)");
        seed_proc_entry(
            &proc_root,
            2000,
            "bash",
            'S',
            1500,
            tty_pts3,
            1000,
            1000,
            &deleted_exe,
        );
        seed_proc_entry(
            &proc_root,
            4003,
            "patmat-rs",
            'R',
            2000,
            tty_pts3,
            1500,
            1000,
            &patmat_exe,
        );
        assert!(
            inspect_cli_binding_in_proc_root(
                &proc_root,
                Some(4003),
                1000,
                100,
                Some("/dev/pts/3"),
                true
            )
            .is_err()
        );
        assert!(process_executable_path_in_proc_root(&proc_root, 2000).is_none());

        //    (e) foreign UID parent
        seed_proc_entry(
            &proc_root, 2000, "bash", 'S', 1500, tty_pts3, 1000, 1001, &bash_exe,
        );
        assert!(
            inspect_cli_binding_in_proc_root(
                &proc_root,
                Some(4003),
                1000,
                100,
                Some("/dev/pts/3"),
                true
            )
            .is_err()
        );

        //    (f) bad TTY path traversal
        assert!(validate_linux_tty_path("/dev/pts/../tty0").is_err());
        assert!(validate_linux_tty_path("/tmp/fake-tty").is_err());
        assert!(validate_linux_tty_path("/dev/pts/3").is_ok());
    }
}
