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
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use patmat_core::bundle::{
    BUNDLE_MANIFEST_FILENAME, BinaryArchFormat, BundleCheckKind, BundleCheckResult, BundleManifest,
    BundleVerificationError, BundleVerificationReport, detect_binary_arch, parse_octal_mode,
    parse_sha256sums, validate_bundle_manifest_structure, validate_launcher_content,
};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::ids::hex;
use patmat_core::service::TargetPlatform;
use sha2::{Digest, Sha256};

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 256 * 1024;
const MAX_LAUNCHER_BYTES: u64 = 2 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 4096;

/// Stream a regular file through SHA-256 using a fixed 64 KiB buffer, returning `(hex_sha256, bytes_read)`.
pub fn sha256_regular_file(path: &Path) -> Result<(String, u64), String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut file =
        fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read error on {}: {e}", path.display())),
        }
    }
    Ok((hex(&hasher.finalize()), total))
}

/// Verify a downloaded release archive against a `SHA256SUMS` file (strictly read-only, zero symlinks).
pub fn verify_archive_checksum(
    archive_path: &Path,
    checksums_path: &Path,
) -> Result<String, BundleVerificationError> {
    let checksums_meta =
        fs::symlink_metadata(checksums_path).map_err(|e| BundleVerificationError {
            check: BundleCheckKind::Integrity,
            path: Some(checksums_path.to_string_lossy().into_owned()),
            message: format!("cannot stat checksums file: {e}"),
        })?;
    if checksums_meta.file_type().is_symlink() || !checksums_meta.file_type().is_file() {
        return Err(BundleVerificationError {
            check: BundleCheckKind::Integrity,
            path: Some(checksums_path.to_string_lossy().into_owned()),
            message: "checksums file must be a regular non-symlink file".to_string(),
        });
    }
    if checksums_meta.len() > MAX_CHECKSUMS_BYTES {
        return Err(BundleVerificationError {
            check: BundleCheckKind::Integrity,
            path: Some(checksums_path.to_string_lossy().into_owned()),
            message: "checksums file exceeds size limit".to_string(),
        });
    }
    let sums_content = fs::read_to_string(checksums_path).map_err(|e| BundleVerificationError {
        check: BundleCheckKind::Integrity,
        path: Some(checksums_path.to_string_lossy().into_owned()),
        message: format!("failed to read checksums file: {e}"),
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
    let (actual, _) = sha256_regular_file(archive_path).map_err(|msg| BundleVerificationError {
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

fn walk_bundle_tree(
    root: &Path,
    rel_prefix: &Path,
    out_files: &mut Vec<(String, PathBuf, fs::Metadata)>,
    errors: &mut Vec<BundleVerificationError>,
) {
    let dir_path = if rel_prefix.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_prefix)
    };
    let entries = match fs::read_dir(&dir_path) {
        Ok(e) => e,
        Err(e) => {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Manifest,
                path: Some(dir_path.to_string_lossy().into_owned()),
                message: format!("cannot read staged directory: {e}"),
            });
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let full = root.join(&rel);
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(e) => {
                errors.push(BundleVerificationError {
                    check: BundleCheckKind::Permissions,
                    path: Some(rel_str),
                    message: format!("cannot stat staged entry: {e}"),
                });
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Permissions,
                path: Some(rel_str),
                message: "staged release bundle must not contain symlinks".to_string(),
            });
            continue;
        }
        #[cfg(windows)]
        if patmat::sys_windows::is_reparse_point(&full).unwrap_or(false) {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Permissions,
                path: Some(rel_str),
                message: "staged release bundle must not contain reparse points or junctions"
                    .to_string(),
            });
            continue;
        }
        #[cfg(unix)]
        {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o022) != 0 {
                errors.push(BundleVerificationError {
                    check: BundleCheckKind::Permissions,
                    path: Some(rel_str.clone()),
                    message: format!("staged entry has group/world-writable mode {:04o}", mode),
                });
            }
        }
        if meta.file_type().is_dir() {
            walk_bundle_tree(root, &rel, out_files, errors);
        } else if meta.file_type().is_file() {
            out_files.push((rel_str, full, meta));
        } else {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Permissions,
                path: Some(rel_str),
                message: "staged release bundle contains unsupported non-regular file type"
                    .to_string(),
            });
        }
    }
}

/// Strictly read-only 6-point verification of an unpacked staged release bundle directory.
/// NEVER modifies any file and NEVER executes the staged binary.
pub fn verify_staged_bundle(
    staged_dir: &Path,
    expected_target: TargetPlatform,
    expected_version: Option<&str>,
    archive_and_checksums: Option<(&Path, &Path)>,
) -> BundleVerificationReport {
    let mut errors: Vec<BundleVerificationError> = Vec::new();
    let mut detected_version: Option<String> = None;

    // Optional archive checksum verification against SHA256SUMS.
    if let Some((archive, sums)) = archive_and_checksums {
        if let Err(err) = verify_archive_checksum(archive, sums) {
            errors.push(err);
        }
    }

    // Check staged directory itself.
    let dir_ok = match fs::symlink_metadata(staged_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Permissions,
                path: Some(staged_dir.to_string_lossy().into_owned()),
                message: "staged bundle root must not be a symlink".to_string(),
            });
            false
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Manifest,
                path: Some(staged_dir.to_string_lossy().into_owned()),
                message: "staged bundle path is not a directory".to_string(),
            });
            false
        }
        Ok(_) => true,
        Err(e) => {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Manifest,
                path: Some(staged_dir.to_string_lossy().into_owned()),
                message: format!("staged bundle directory not readable: {e}"),
            });
            false
        }
    };

    if dir_ok {
        let manifest_path = staged_dir.join(BUNDLE_MANIFEST_FILENAME);
        let manifest_opt: Option<BundleManifest> = match fs::symlink_metadata(&manifest_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                errors.push(BundleVerificationError {
                    check: BundleCheckKind::Permissions,
                    path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                    message: "bundle-manifest.json must not be a symlink".to_string(),
                });
                None
            }
            Ok(meta) if !meta.file_type().is_file() || meta.len() > MAX_MANIFEST_BYTES => {
                errors.push(BundleVerificationError {
                    check: BundleCheckKind::Manifest,
                    path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                    message: "bundle-manifest.json is not a valid regular file within size limits"
                        .to_string(),
                });
                None
            }
            Ok(_) => match fs::read_to_string(&manifest_path) {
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
                Err(e) => {
                    errors.push(BundleVerificationError {
                        check: BundleCheckKind::Manifest,
                        path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                        message: format!("failed to read bundle-manifest.json: {e}"),
                    });
                    None
                }
            },
            Err(e) => {
                errors.push(BundleVerificationError {
                    check: BundleCheckKind::Manifest,
                    path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                    message: format!("missing bundle-manifest.json: {e}"),
                });
                None
            }
        };

        // Walk staged directory to detect symlinks, writable perms, and unmanifested executables.
        let mut staged_files = Vec::new();
        walk_bundle_tree(staged_dir, Path::new(""), &mut staged_files, &mut errors);

        if let Some(manifest) = manifest_opt {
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
                    let is_exec = (meta.permissions().mode() & 0o111) != 0;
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
                            format!("unmanifested executable file '{rel}' present in staged bundle")
                        } else {
                            format!("unmanifested file '{rel}' present in staged bundle")
                        },
                    });
                }
            }

            // Per-entry file existence, permissions, size, and SHA-256 checks.
            for entry in &manifest.files {
                if patmat_core::bundle::validate_relative_bundle_path(&entry.path).is_err() {
                    continue;
                }
                let full = staged_dir.join(&entry.path);
                let meta = match fs::symlink_metadata(&full) {
                    Ok(m) => m,
                    Err(e) => {
                        errors.push(BundleVerificationError {
                            check: BundleCheckKind::Manifest,
                            path: Some(entry.path.clone()),
                            message: format!("manifested file missing: {e}"),
                        });
                        continue;
                    }
                };
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    errors.push(BundleVerificationError {
                        check: BundleCheckKind::Permissions,
                        path: Some(entry.path.clone()),
                        message: "manifested entry must be a regular non-symlink file".to_string(),
                    });
                    continue;
                }

                // Permissions verification
                #[cfg(unix)]
                {
                    let actual_mode = meta.permissions().mode() & 0o777;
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
                #[cfg(windows)]
                {
                    if patmat::sys_windows::is_reparse_point(&full).unwrap_or(false) {
                        errors.push(BundleVerificationError {
                            check: BundleCheckKind::Permissions,
                            path: Some(entry.path.clone()),
                            message: format!(
                                "file '{}' is a reparse point / junction (forbidden in release bundle)",
                                entry.path
                            ),
                        });
                    }
                    let _ = parse_octal_mode(&entry.mode);
                }

                // Size & SHA-256 integrity verification
                match sha256_regular_file(&full) {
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
                        errors.push(BundleVerificationError {
                            check: BundleCheckKind::Integrity,
                            path: Some(entry.path.clone()),
                            message: msg,
                        });
                    }
                }
            }

            // Architecture verification from actual executable header bytes.
            let bin_full = staged_dir.join(&manifest.binary_path);
            if let Ok(meta) = fs::symlink_metadata(&bin_full) {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    match fs::File::open(&bin_full) {
                        Ok(mut f) => {
                            let mut hdr = vec![0u8; MAX_HEADER_BYTES];
                            match f.read(&mut hdr) {
                                Ok(n) => {
                                    hdr.truncate(n);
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
                        Err(e) => {
                            errors.push(BundleVerificationError {
                                check: BundleCheckKind::Architecture,
                                path: Some(manifest.binary_path.clone()),
                                message: format!("failed to open binary for arch check: {e}"),
                            });
                        }
                    }
                }
            }

            // Launcher content & version parity check.
            let launcher_full = staged_dir.join(&manifest.launcher_path);
            if let Ok(meta) = fs::symlink_metadata(&launcher_full) {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    if meta.len() > MAX_LAUNCHER_BYTES {
                        errors.push(BundleVerificationError {
                            check: BundleCheckKind::Launcher,
                            path: Some(manifest.launcher_path.clone()),
                            message: "launcher file exceeds size limit".to_string(),
                        });
                    } else {
                        match fs::read_to_string(&launcher_full) {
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
                            Err(e) => {
                                errors.push(BundleVerificationError {
                                    check: BundleCheckKind::Launcher,
                                    path: Some(manifest.launcher_path.clone()),
                                    message: format!("launcher is not valid UTF-8: {e}"),
                                });
                            }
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

    BundleVerificationReport {
        ok: errors.is_empty(),
        target: Some(expected_target),
        patmat_version: detected_version,
        checks,
        errors,
    }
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
    let report = verify_staged_bundle(
        staged_dir,
        expected_target,
        expected_version,
        archive_and_checksums,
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
}
