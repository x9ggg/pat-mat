//! Pure prebuilt release bundle schema, platform binary header verification, checksum parsing,
//! and 6-point pre-replacement verification logic (Issue #47 AC3; ADR 0009, Q7, Q24).
//!
//! Verifies ALL 6 required invariants before any existing installation is modified:
//! 1. Version (`bundle-manifest.json`, expected version, launcher version)
//! 2. Architecture (manifest target + actual executable header magic/CPU type)
//! 3. Launcher (path, capability marker, version parity, non-symlink)
//! 4. Manifest (strict JSON schema, clean relative paths, required payload files)
//! 5. Permissions (no symlinks, no group/world write bits, executable bits on binary & Unix launcher)
//! 6. Integrity (archive SHA-256 against `SHA256SUMS` + per-file SHA-256 and exact byte sizes)

use serde::{Deserialize, Serialize};

use crate::service::TargetPlatform;

/// Schema version for `bundle-manifest.json` packaged inside every prebuilt release bundle.
pub const BUNDLE_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Canonical manifest filename inside a release bundle root.
pub const BUNDLE_MANIFEST_FILENAME: &str = "bundle-manifest.json";
/// Required zero-write dry-run capability marker in POSIX `scripts/patmat`.
pub const LAUNCHER_DRY_RUN_CAPABILITY: &str = "# patmat-capability: zero-write-dry-run-v1";

/// Required payload files (in addition to platform launcher & binary) inside every release bundle.
pub const BUNDLE_REQUIRED_DATA_FILES: &[&str] =
    &["SKILL.md", "mods/patmat/main.js", "mods/patmat/mod.json"];

/// One file recorded in `bundle-manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleFileEntry {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    /// Octal mode string for Unix permissions (e.g. `"0755"`, `"0644"`).
    pub mode: String,
    pub executable: bool,
    #[serde(default = "default_true")]
    pub required: bool,
}

fn default_true() -> bool {
    true
}

/// Authoritative manifest embedded inside every prebuilt release bundle (`bundle-manifest.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub schema_version: u32,
    pub patmat_version: String,
    pub target: TargetPlatform,
    pub os: String,
    pub arch: String,
    pub launcher_path: String,
    pub binary_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    pub files: Vec<BundleFileEntry>,
}

/// One of the 6 mandatory pre-replacement verification checks (Issue #47 AC3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleCheckKind {
    Version,
    Architecture,
    Launcher,
    Manifest,
    Permissions,
    Integrity,
}

impl BundleCheckKind {
    pub const ALL: &'static [BundleCheckKind] = &[
        BundleCheckKind::Version,
        BundleCheckKind::Architecture,
        BundleCheckKind::Launcher,
        BundleCheckKind::Manifest,
        BundleCheckKind::Permissions,
        BundleCheckKind::Integrity,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            BundleCheckKind::Version => "version",
            BundleCheckKind::Architecture => "architecture",
            BundleCheckKind::Launcher => "launcher",
            BundleCheckKind::Manifest => "manifest",
            BundleCheckKind::Permissions => "permissions",
            BundleCheckKind::Integrity => "integrity",
        }
    }
}

/// Outcome of one bundle verification dimension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleCheckResult {
    pub check: BundleCheckKind,
    pub ok: bool,
    pub detail: String,
}

/// Structured bundle verification failure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVerificationError {
    pub check: BundleCheckKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
}

/// Complete verification report returned before replacing an existing installation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVerificationReport {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<TargetPlatform>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patmat_version: Option<String>,
    pub checks: Vec<BundleCheckResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<BundleVerificationError>,
}

/// Detected executable header architecture from the first bytes of `patmat-rs` / `patmat-rs.exe`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryArchFormat {
    MachOArm64,
    Elf64X86_64,
    Elf64Aarch64,
    Pe64X86_64,
}

impl BinaryArchFormat {
    pub const fn expected_for(target: TargetPlatform) -> Self {
        match target {
            TargetPlatform::MacosArm64 => BinaryArchFormat::MachOArm64,
            TargetPlatform::LinuxX64 => BinaryArchFormat::Elf64X86_64,
            TargetPlatform::LinuxArm64 => BinaryArchFormat::Elf64Aarch64,
            TargetPlatform::WindowsX64 => BinaryArchFormat::Pe64X86_64,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            BinaryArchFormat::MachOArm64 => "macho_arm64",
            BinaryArchFormat::Elf64X86_64 => "elf64_x86_64",
            BinaryArchFormat::Elf64Aarch64 => "elf64_aarch64",
            BinaryArchFormat::Pe64X86_64 => "pe64_x86_64",
        }
    }
}

/// Inspect executable header bytes to confirm the binary matches one of the 4 official target
/// architectures without executing the untrusted binary or invoking external tools.
pub fn detect_binary_arch(bytes: &[u8]) -> Result<BinaryArchFormat, String> {
    if bytes.len() < 4 {
        return Err("binary is too short to contain an executable header".to_string());
    }

    // 1. Mach-O 64-bit little-endian (MH_MAGIC_64 = 0xfeedfacf -> bytes CF FA ED FE).
    if bytes[0..4] == [0xcf, 0xfa, 0xed, 0xfe] {
        if bytes.len() < 8 {
            return Err("truncated Mach-O 64-bit header".to_string());
        }
        let cputype = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        // CPU_TYPE_ARM64 = 0x0100000c (16777228)
        if cputype == 0x0100_000c {
            return Ok(BinaryArchFormat::MachOArm64);
        }
        return Err(format!(
            "unsupported Mach-O 64-bit cputype 0x{cputype:08x} (expected arm64 0x0100000c)"
        ));
    }

    // 2. Mach-O Universal/Fat binary (FAT_MAGIC = 0xcafebabe big-endian).
    if bytes[0..4] == [0xca, 0xfe, 0xba, 0xbe] {
        if bytes.len() < 8 {
            return Err("truncated Mach-O fat header".to_string());
        }
        let nfat = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        if nfat == 0 || nfat > 16 {
            return Err(format!("invalid Mach-O fat slice count {nfat}"));
        }
        let needed = 8 + nfat * 20;
        if bytes.len() < needed {
            return Err("truncated Mach-O fat arch table".to_string());
        }
        for i in 0..nfat {
            let off = 8 + i * 20;
            let cputype =
                u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
            if cputype == 0x0100_000c {
                return Ok(BinaryArchFormat::MachOArm64);
            }
        }
        return Err("Mach-O universal binary does not contain an arm64 slice".to_string());
    }

    // 3. ELF64 little-endian (`\x7fELF`, EI_CLASS=2, EI_DATA=1).
    if bytes[0..4] == [0x7f, b'E', b'L', b'F'] {
        if bytes.len() < 20 {
            return Err("truncated ELF header".to_string());
        }
        if bytes[4] != 2 || bytes[5] != 1 {
            return Err(format!(
                "unsupported ELF class/endianness ({}, {}); expected 64-bit little-endian",
                bytes[4], bytes[5]
            ));
        }
        let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        return match e_machine {
            62 => Ok(BinaryArchFormat::Elf64X86_64),   // EM_X86_64
            183 => Ok(BinaryArchFormat::Elf64Aarch64), // EM_AARCH64
            other => Err(format!(
                "unsupported ELF64 e_machine {other} (expected 62=x86_64 or 183=aarch64)"
            )),
        };
    }

    // 4. PE32+ (`MZ`, e_lfanew at 0x3c -> `PE\0\0`, Machine = 0x8664 AMD64).
    if bytes[0..2] == *b"MZ" {
        if bytes.len() < 0x40 {
            return Err("truncated DOS/PE header".to_string());
        }
        let pe_off =
            u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
        if bytes.len() < pe_off.saturating_add(6) {
            return Err("truncated PE signature/COFF header".to_string());
        }
        if &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
            return Err("invalid PE signature".to_string());
        }
        let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
        if machine == 0x8664 {
            return Ok(BinaryArchFormat::Pe64X86_64);
        }
        return Err(format!(
            "unsupported PE machine 0x{machine:04x} (expected x64 0x8664)"
        ));
    }

    Err("unrecognized executable header magic".to_string())
}

/// Validate that a bundle entry path is strictly a clean, normalized relative POSIX path with zero
/// traversal (`..`), zero leading `/`, zero backslashes, and zero NUL bytes.
pub fn validate_relative_bundle_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("bundle entry path must not be empty".to_string());
    }
    if path.starts_with('/') || path.contains('\\') || path.contains('\0') {
        return Err(format!("unsafe bundle path '{path}'"));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("bundle path contains invalid segment: '{path}'"));
        }
    }
    Ok(())
}

/// Validate a 64-character lowercase hexadecimal SHA-256 string.
pub fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse an octal permission string like `"0755"` or `"0644"`.
pub fn parse_octal_mode(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4
        || !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b))
    {
        return None;
    }
    u32::from_str_radix(trimmed, 8).ok()
}

/// Parse a standard `SHA256SUMS` file (`<64hex>  <filename>` or `<64hex> *<filename>`) and return
/// the expected lowercase hex SHA-256 digest for `archive_name`.
pub fn parse_sha256sums(content: &str, archive_name: &str) -> Result<String, String> {
    let mut matched: Option<String> = None;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let digest = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let rest = parts.next().unwrap_or("").trim();
        let fname = rest.trim_start_matches('*').trim_start_matches("./");
        if fname == archive_name {
            if !is_valid_sha256_hex(&digest) {
                return Err(format!(
                    "SHA256SUMS entry for '{archive_name}' has invalid SHA-256 digest"
                ));
            }
            if matched.is_some() {
                return Err(format!(
                    "SHA256SUMS contains duplicate entries for '{archive_name}'"
                ));
            }
            matched = Some(digest);
        }
    }
    matched.ok_or_else(|| format!("SHA256SUMS has no entry for '{archive_name}'"))
}

/// Validate `bundle-manifest.json` structure, version/target parity, path safety, and required
/// payload completeness before touching the filesystem.
pub fn validate_bundle_manifest_structure(
    manifest: &BundleManifest,
    expected_target: TargetPlatform,
    expected_version: Option<&str>,
) -> Vec<BundleVerificationError> {
    let mut errors = Vec::new();

    if manifest.schema_version != BUNDLE_MANIFEST_SCHEMA_VERSION {
        errors.push(BundleVerificationError {
            check: BundleCheckKind::Manifest,
            path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
            message: format!(
                "unsupported bundle manifest schema_version {} (expected {BUNDLE_MANIFEST_SCHEMA_VERSION})",
                manifest.schema_version
            ),
        });
    }

    if manifest.patmat_version.trim().is_empty() {
        errors.push(BundleVerificationError {
            check: BundleCheckKind::Version,
            path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
            message: "bundle manifest patmat_version is empty".to_string(),
        });
    } else if let Some(exp) = expected_version {
        let norm_exp = exp.trim().strip_prefix('v').unwrap_or(exp.trim());
        let norm_got = manifest
            .patmat_version
            .trim()
            .strip_prefix('v')
            .unwrap_or(manifest.patmat_version.trim());
        if norm_got != norm_exp {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Version,
                path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
                message: format!(
                    "bundle version '{}' does not match expected version '{}'",
                    manifest.patmat_version, exp
                ),
            });
        }
    }

    if manifest.target != expected_target
        || manifest.os != expected_target.os()
        || manifest.arch != expected_target.arch()
    {
        errors.push(BundleVerificationError {
            check: BundleCheckKind::Architecture,
            path: Some(BUNDLE_MANIFEST_FILENAME.to_string()),
            message: format!(
                "bundle target {} ({}/{}) does not match expected target {} ({}/{})",
                manifest.target,
                manifest.os,
                manifest.arch,
                expected_target,
                expected_target.os(),
                expected_target.arch()
            ),
        });
    }

    if manifest.launcher_path != expected_target.launcher_rel_path() {
        errors.push(BundleVerificationError {
            check: BundleCheckKind::Launcher,
            path: Some(manifest.launcher_path.clone()),
            message: format!(
                "bundle launcher_path '{}' does not match expected '{}'",
                manifest.launcher_path,
                expected_target.launcher_rel_path()
            ),
        });
    }
    if manifest.binary_path != expected_target.binary_rel_path() {
        errors.push(BundleVerificationError {
            check: BundleCheckKind::Manifest,
            path: Some(manifest.binary_path.clone()),
            message: format!(
                "bundle binary_path '{}' does not match expected '{}'",
                manifest.binary_path,
                expected_target.binary_rel_path()
            ),
        });
    }

    let mut seen = std::collections::HashSet::new();
    for entry in &manifest.files {
        if let Err(msg) = validate_relative_bundle_path(&entry.path) {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Manifest,
                path: Some(entry.path.clone()),
                message: msg,
            });
            continue;
        }
        if !seen.insert(entry.path.as_str()) {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Manifest,
                path: Some(entry.path.clone()),
                message: format!("duplicate manifest entry '{}'", entry.path),
            });
        }
        if !is_valid_sha256_hex(&entry.sha256) {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Integrity,
                path: Some(entry.path.clone()),
                message: format!("invalid sha256 digest for '{}'", entry.path),
            });
        }
        match parse_octal_mode(&entry.mode) {
            None => errors.push(BundleVerificationError {
                check: BundleCheckKind::Permissions,
                path: Some(entry.path.clone()),
                message: format!("invalid mode '{}' for '{}'", entry.mode, entry.path),
            }),
            Some(mode) => {
                if (mode & 0o022) != 0 {
                    errors.push(BundleVerificationError {
                        check: BundleCheckKind::Permissions,
                        path: Some(entry.path.clone()),
                        message: format!(
                            "manifest mode {:04o} for '{}' allows group/world writes",
                            mode, entry.path
                        ),
                    });
                }
                if entry.executable && !expected_target.is_windows() && (mode & 0o111) == 0 {
                    errors.push(BundleVerificationError {
                        check: BundleCheckKind::Permissions,
                        path: Some(entry.path.clone()),
                        message: format!(
                            "executable entry '{}' declares non-executable mode {:04o}",
                            entry.path, mode
                        ),
                    });
                }
            }
        }
    }

    // Required entries must all be declared in manifest.files.
    for req in [
        manifest.launcher_path.as_str(),
        manifest.binary_path.as_str(),
    ]
    .into_iter()
    .chain(BUNDLE_REQUIRED_DATA_FILES.iter().copied())
    {
        if !seen.contains(req) {
            errors.push(BundleVerificationError {
                check: BundleCheckKind::Manifest,
                path: Some(req.to_string()),
                message: format!("required bundle file '{req}' is missing from manifest"),
            });
        }
    }

    errors
}

/// Validate the staged launcher contents for version parity and zero-write dry-run capability.
pub fn validate_launcher_content(
    target: TargetPlatform,
    content: &str,
    expected_version: &str,
) -> Result<(), String> {
    let norm_ver = expected_version
        .trim()
        .strip_prefix('v')
        .unwrap_or(expected_version.trim());
    if target.is_windows() {
        if !content.contains("patmat-rs.exe") {
            return Err("Windows launcher does not invoke patmat-rs.exe".to_string());
        }
        if !content.contains("patmat-capability: zero-write-dry-run-v1") {
            return Err(
                "Windows launcher missing required capability marker 'patmat-capability: zero-write-dry-run-v1'"
                    .to_string(),
            );
        }
        let found_ver = content.lines().take(30).find_map(|raw_line| {
            let line = raw_line.trim();
            let stripped = line
                .strip_prefix("set ")
                .or_else(|| line.strip_prefix("SET "))
                .unwrap_or(line)
                .trim()
                .trim_matches('"');
            let rest = stripped
                .strip_prefix("PATMAT_VERSION=")
                .or_else(|| stripped.strip_prefix("VERSION="))?;
            let v = rest.trim().trim_matches('"').trim_matches('\'');
            (!v.is_empty()).then_some(v)
        });
        return match found_ver {
            Some(v) if v == norm_ver => Ok(()),
            Some(v) => Err(format!(
                "Windows launcher VERSION={v} does not match bundle version {norm_ver}"
            )),
            None => Err("Windows launcher missing VERSION= declaration".to_string()),
        };
    }

    if !content.starts_with("#!/usr/bin/env bash") && !content.starts_with("#!/bin/bash") {
        return Err("Unix launcher missing bash shebang".to_string());
    }
    if !content
        .lines()
        .any(|l| l.trim() == LAUNCHER_DRY_RUN_CAPABILITY)
    {
        return Err(format!(
            "Unix launcher missing required capability marker '{LAUNCHER_DRY_RUN_CAPABILITY}'"
        ));
    }
    let found_ver = content.lines().take(30).find_map(|line| {
        let rest = line.strip_prefix("VERSION=")?;
        let v = rest
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        (!v.is_empty()).then_some(v)
    });
    match found_ver {
        Some(v) if v == norm_ver => Ok(()),
        Some(v) => Err(format!(
            "Unix launcher VERSION={v} does not match bundle version {norm_ver}"
        )),
        None => Err("Unix launcher missing VERSION= declaration".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_binary_arch_validates_all_four_target_formats() {
        // Mach-O 64-bit arm64
        let macho_arm64 = [0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01];
        assert_eq!(
            detect_binary_arch(&macho_arm64).unwrap(),
            BinaryArchFormat::MachOArm64
        );
        // Mach-O 64-bit x86_64 must be rejected
        let macho_x64 = [0xcf, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x01];
        assert!(detect_binary_arch(&macho_x64).is_err());

        // ELF64 x86_64
        let mut elf_x64 = [0u8; 24];
        elf_x64[0..4].copy_from_slice(b"\x7fELF");
        elf_x64[4] = 2;
        elf_x64[5] = 1;
        elf_x64[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert_eq!(
            detect_binary_arch(&elf_x64).unwrap(),
            BinaryArchFormat::Elf64X86_64
        );

        // ELF64 aarch64
        let mut elf_arm64 = elf_x64;
        elf_arm64[18..20].copy_from_slice(&183u16.to_le_bytes());
        assert_eq!(
            detect_binary_arch(&elf_arm64).unwrap(),
            BinaryArchFormat::Elf64Aarch64
        );

        // PE32+ x64
        let mut pe_x64 = vec![0u8; 0x90];
        pe_x64[0..2].copy_from_slice(b"MZ");
        pe_x64[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe_x64[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe_x64[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        assert_eq!(
            detect_binary_arch(&pe_x64).unwrap(),
            BinaryArchFormat::Pe64X86_64
        );

        // Random text rejected
        assert!(detect_binary_arch(b"#!/bin/sh\necho fake\n").is_err());
    }

    #[test]
    fn parse_sha256sums_handles_standard_and_rejects_malformed_or_missing() {
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sums = format!("{digest}  patmat-0.1.0-macos-arm64.tar.gz\n");
        assert_eq!(
            parse_sha256sums(&sums, "patmat-0.1.0-macos-arm64.tar.gz").unwrap(),
            digest
        );
        assert!(parse_sha256sums(&sums, "patmat-0.1.0-linux-x64.tar.gz").is_err());
        assert!(
            parse_sha256sums(
                "not-a-sha  patmat-0.1.0-macos-arm64.tar.gz\n",
                "patmat-0.1.0-macos-arm64.tar.gz"
            )
            .is_err()
        );
    }

    #[test]
    fn validate_bundle_manifest_rejects_traversal_world_writable_and_arch_mismatch() {
        let sha = "a".repeat(64);
        let good = BundleManifest {
            schema_version: BUNDLE_MANIFEST_SCHEMA_VERSION,
            patmat_version: "0.1.0".into(),
            target: TargetPlatform::MacosArm64,
            os: "macos".into(),
            arch: "arm64".into(),
            launcher_path: "scripts/patmat".into(),
            binary_path: "bin/patmat-rs".into(),
            git_commit: Some("abc1234".into()),
            files: vec![
                BundleFileEntry {
                    path: "scripts/patmat".into(),
                    sha256: sha.clone(),
                    size_bytes: 100,
                    mode: "0755".into(),
                    executable: true,
                    required: true,
                },
                BundleFileEntry {
                    path: "bin/patmat-rs".into(),
                    sha256: sha.clone(),
                    size_bytes: 200,
                    mode: "0755".into(),
                    executable: true,
                    required: true,
                },
                BundleFileEntry {
                    path: "SKILL.md".into(),
                    sha256: sha.clone(),
                    size_bytes: 50,
                    mode: "0644".into(),
                    executable: false,
                    required: true,
                },
                BundleFileEntry {
                    path: "mods/patmat/main.js".into(),
                    sha256: sha.clone(),
                    size_bytes: 50,
                    mode: "0644".into(),
                    executable: false,
                    required: true,
                },
                BundleFileEntry {
                    path: "mods/patmat/mod.json".into(),
                    sha256: sha.clone(),
                    size_bytes: 50,
                    mode: "0644".into(),
                    executable: false,
                    required: true,
                },
            ],
        };
        assert!(
            validate_bundle_manifest_structure(&good, TargetPlatform::MacosArm64, Some("v0.1.0"))
                .is_empty()
        );

        // Wrong target -> Architecture error
        let wrong_target =
            validate_bundle_manifest_structure(&good, TargetPlatform::LinuxX64, Some("0.1.0"));
        assert!(
            wrong_target
                .iter()
                .any(|e| e.check == BundleCheckKind::Architecture)
        );

        // Wrong version -> Version error
        let wrong_ver =
            validate_bundle_manifest_structure(&good, TargetPlatform::MacosArm64, Some("0.2.0"));
        assert!(
            wrong_ver
                .iter()
                .any(|e| e.check == BundleCheckKind::Version)
        );

        // Path traversal & world-writable rejected
        let mut bad = good.clone();
        bad.files.push(BundleFileEntry {
            path: "../evil".into(),
            sha256: sha.clone(),
            size_bytes: 1,
            mode: "0777".into(),
            executable: true,
            required: false,
        });
        bad.files[0].mode = "0777".into();
        let bad_errs =
            validate_bundle_manifest_structure(&bad, TargetPlatform::MacosArm64, Some("0.1.0"));
        assert!(
            bad_errs
                .iter()
                .any(|e| e.check == BundleCheckKind::Manifest)
        );
        assert!(
            bad_errs
                .iter()
                .any(|e| e.check == BundleCheckKind::Permissions)
        );
    }

    #[test]
    fn validate_launcher_content_checks_capability_and_version() {
        let good =
            "#!/usr/bin/env bash\n# patmat-capability: zero-write-dry-run-v1\nVERSION=0.1.0\n";
        assert!(validate_launcher_content(TargetPlatform::MacosArm64, good, "0.1.0").is_ok());
        assert!(validate_launcher_content(TargetPlatform::MacosArm64, good, "0.2.0").is_err());
        let no_cap = "#!/usr/bin/env bash\nVERSION=0.1.0\n";
        assert!(validate_launcher_content(TargetPlatform::MacosArm64, no_cap, "0.1.0").is_err());
    }
}
