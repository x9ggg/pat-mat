//! Installation ownership manifest (`install-manifest.json`) and multi-step failure recovery
//! manifest (`RecoveryManifest`) for Issue #32.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::install::fs_safe::{
    FsProtectError, atomic_write_private_file, ensure_private_install_dir, now_utc_timestamps,
};

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MANIFEST_FILENAME: &str = "install-manifest.json";

/// Explicit ownership classification for an installed artifact against `install-manifest.json`
/// (SPEC-W1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnershipEvidence<'a> {
    /// `install-manifest.json` does not exist (`Ok(None)`). Only artifacts matching a known
    /// Phase 1 (`938b06b` / `v0.1.0`) standard shape may be migrated or removed.
    LegacyWithoutManifest,
    /// `install-manifest.json` exists (or is corrupt), and this artifact is NOT tracked as
    /// installer-owned for its expected kind and logical path. Always preserve.
    Untracked,
    /// `install-manifest.json` explicitly recorded this artifact as pre-existing before
    /// `patmat install`. Always preserve on uninstall.
    Preexisting,
    /// `install-manifest.json` tracks this artifact as `Created` or `Modified` with matching
    /// kind and logical path. Callers must still verify required digests/targets.
    Managed(&'a ManifestEntry),
}

/// Three-state result of loading `install-manifest.json` read-only during planning so a corrupt
/// manifest can NEVER fall back to [`OwnershipEvidence::LegacyWithoutManifest`].
#[derive(Clone, Copy, Debug)]
pub enum LoadedManifest<'a> {
    Absent,
    Present(&'a InstallManifest),
    Corrupt,
}

impl<'a> LoadedManifest<'a> {
    pub fn as_manifest(self) -> Option<&'a InstallManifest> {
        match self {
            LoadedManifest::Present(m) => Some(m),
            LoadedManifest::Absent | LoadedManifest::Corrupt => None,
        }
    }

    pub fn classify(
        self,
        candidate_ids: &[&str],
        expected_kind: EntryKind,
        logical_path: &Path,
    ) -> OwnershipEvidence<'a> {
        match self {
            LoadedManifest::Absent => OwnershipEvidence::LegacyWithoutManifest,
            LoadedManifest::Corrupt => OwnershipEvidence::Untracked,
            LoadedManifest::Present(m) => {
                let mut found_preexisting = false;
                for id in candidate_ids {
                    let Some(entry) = m.find_entry(id) else {
                        continue;
                    };
                    if entry.kind != expected_kind
                        || !logical_paths_match(Path::new(&entry.path), logical_path)
                    {
                        continue;
                    }
                    if entry.ownership == EntryOwnership::Preexisting {
                        found_preexisting = true;
                        continue;
                    }
                    return OwnershipEvidence::Managed(entry);
                }
                if found_preexisting {
                    OwnershipEvidence::Preexisting
                } else {
                    OwnershipEvidence::Untracked
                }
            }
        }
    }
}

pub(crate) fn logical_paths_match(a: &Path, b: &Path) -> bool {
    let basic =
        a == b || crate::paths::normalize_tmp_path(a) == crate::paths::normalize_tmp_path(b);
    #[cfg(windows)]
    {
        basic
            || patmat::sys_windows::normalize_windows_key_path(a)
                == patmat::sys_windows::normalize_windows_key_path(b)
    }
    #[cfg(not(windows))]
    {
        basic
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryOwnership {
    Created,
    Modified,
    Preexisting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Symlink,
    MarkdownSection,
    TomlSection,
    JsonRule,
    JsonMcpServer,
    ServiceUnit,
    CopiedFile,
    HerdrIntegration,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub id: String,
    pub kind: EntryKind,
    pub component: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub ownership: EntryOwnership,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_section: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_sha256: Option<String>,
    pub preexisting: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallManifest {
    pub schema_version: u32,
    pub installed_at: String,
    pub updated_at: String,
    pub patmat_version: String,
    pub repo_root: String,
    pub shim_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_ref: Option<String>,
    pub entries: Vec<ManifestEntry>,
}

impl InstallManifest {
    pub fn new(
        patmat_version: impl Into<String>,
        repo_root: impl Into<String>,
        shim_path: impl Into<String>,
        binary_path: Option<String>,
        git_commit: Option<String>,
        pinned_ref: Option<String>,
    ) -> Self {
        let (_, now) = now_utc_timestamps();
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            installed_at: now.clone(),
            updated_at: now,
            patmat_version: patmat_version.into(),
            repo_root: repo_root.into(),
            shim_path: shim_path.into(),
            binary_path,
            git_commit,
            pinned_ref,
            entries: Vec::new(),
        }
    }

    pub fn manifest_path(install_state_dir: &Path) -> PathBuf {
        install_state_dir.join(MANIFEST_FILENAME)
    }

    pub fn find_entry(&self, id: &str) -> Option<&ManifestEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn upsert_entry(&mut self, entry: ManifestEntry) {
        if let Some(existing) = self.entries.iter_mut().find(|e| e.id == entry.id) {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
    }

    pub fn remove_entry(&mut self, id: &str) {
        self.entries.retain(|e| e.id != id);
    }

    /// Read and validate `install-manifest.json` purely read-only. Returns `Ok(None)` if the
    /// manifest does not exist yet.
    pub fn load_readonly(install_state_dir: &Path) -> Result<Option<Self>, String> {
        let path = Self::manifest_path(install_state_dir);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot stat {}: {e}", path.display())),
        };
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlinked ownership manifest {}",
                path.display()
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "ownership manifest {} is not a regular file",
                path.display()
            ));
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let parsed: InstallManifest = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
        if parsed.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(format!(
                "unsupported install manifest schema_version {} in {} (expected {MANIFEST_SCHEMA_VERSION})",
                parsed.schema_version,
                path.display()
            ));
        }
        Ok(Some(parsed))
    }

    /// Persist `install-manifest.json` atomically with mode `0600` inside `0700` `install_state_dir`.
    pub fn save_atomic(&mut self, install_state_dir: &Path) -> Result<PathBuf, FsProtectError> {
        ensure_private_install_dir(install_state_dir)?;
        let (_, now) = now_utc_timestamps();
        self.updated_at = now;
        let path = Self::manifest_path(install_state_dir);
        let mut bytes = serde_json::to_vec_pretty(self).map_err(|e| FsProtectError::Io {
            path: path.clone(),
            op: "serialize install manifest",
            message: e.to_string(),
        })?;
        bytes.push(b'\n');
        atomic_write_private_file(&path, &bytes, 0o600)?;
        Ok(path)
    }
}

/// One already-applied mutating step recorded for multi-step failure recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedStep {
    pub step: String,
    pub action: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub real_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub restore_hint: String,
}

/// Structured recovery manifest emitted (and saved when a backup dir exists) if a multi-step
/// install or uninstall fails partway through.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryManifest {
    pub mode: String,
    pub failed_at: String,
    pub failed_step: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_path: Option<String>,
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_manifest_path: Option<String>,
    pub applied_steps: Vec<AppliedStep>,
    pub pending_steps: Vec<String>,
}

impl RecoveryManifest {
    pub fn save_to_dir(&mut self, dir: &Path) -> Result<PathBuf, FsProtectError> {
        let path = dir.join("recovery-manifest.json");
        self.saved_manifest_path = Some(path.to_string_lossy().into_owned());
        let mut bytes = serde_json::to_vec_pretty(self).map_err(|e| FsProtectError::Io {
            path: path.clone(),
            op: "serialize recovery manifest",
            message: e.to_string(),
        })?;
        bytes.push(b'\n');
        atomic_write_private_file(&path, &bytes, 0o600)?;
        Ok(path)
    }

    pub fn render_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "Recovery manifest ({} interrupted during {}):",
            self.mode, self.failed_step
        ));
        if let Some(ref fp) = self.failed_path {
            lines.push(format!("  failed path : {fp}"));
        }
        lines.push(format!("  reason      : {}", self.error));
        if let Some(ref bdir) = self.backup_dir {
            lines.push(format!("  backup dir  : {bdir}"));
        }
        if let Some(ref saved) = self.saved_manifest_path {
            lines.push(format!("  saved file  : {saved}"));
        }
        if self.applied_steps.is_empty() {
            lines.push("  applied     : none (no prior files or links were changed)".to_string());
        } else {
            lines.push("  applied steps (restore in reverse order if rolling back):".to_string());
            for (idx, step) in self.applied_steps.iter().rev().enumerate() {
                let n = idx + 1;
                lines.push(format!(
                    "    {n}. [{}] {} ({})",
                    step.action, step.path, step.step
                ));
                if let Some(ref bak) = step.backup_path {
                    lines.push(format!("       backup : {bak}"));
                }
                lines.push(format!("       restore: {}", step.restore_hint));
            }
        }
        if !self.pending_steps.is_empty() {
            lines.push("  not applied :".to_string());
            for p in &self.pending_steps {
                lines.push(format!("    - {p}"));
            }
        }
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn manifest_round_trips_atomically_with_private_permissions() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");

        assert!(
            InstallManifest::load_readonly(&state_dir)
                .unwrap()
                .is_none()
        );

        let mut m = InstallManifest::new(
            "0.1.0",
            "/repo/pat-mat",
            "/repo/pat-mat/scripts/patmat",
            Some("/repo/pat-mat/target/release/patmat-rs".to_string()),
            Some("20e05b0".to_string()),
            Some("v0.1.0".to_string()),
        );
        m.upsert_entry(ManifestEntry {
            id: "pointer:claude".to_string(),
            kind: EntryKind::MarkdownSection,
            component: "pointer".to_string(),
            path: "/home/u/.claude/CLAUDE.md".to_string(),
            target: Some("/home/u/.claude/CLAUDE.md".to_string()),
            ownership: EntryOwnership::Modified,
            managed_section: Some("## pat&mat".to_string()),
            content_sha256: Some("abc".to_string()),
            section_sha256: Some("def".to_string()),
            preexisting: true,
            backup_path: Some("/backup/claude.bak".to_string()),
            updated_at: "2026-12-15T21:00:00Z".to_string(),
        });

        let path = m.save_atomic(&state_dir).unwrap();
        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        #[cfg(not(unix))]
        let _ = path;

        let loaded = InstallManifest::load_readonly(&state_dir).unwrap().unwrap();
        assert_eq!(loaded.pinned_ref.as_deref(), Some("v0.1.0"));
        assert_eq!(
            loaded
                .find_entry("pointer:claude")
                .unwrap()
                .section_sha256
                .as_deref(),
            Some("def")
        );
    }

    #[test]
    fn corrupt_manifest_is_reported_without_mutating_file() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let path = InstallManifest::manifest_path(&state_dir);
        fs::write(&path, "{ invalid json").unwrap();

        let err = InstallManifest::load_readonly(&state_dir).unwrap_err();
        assert!(err.contains("invalid JSON"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ invalid json");
    }
}
