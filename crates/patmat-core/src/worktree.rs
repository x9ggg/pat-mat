//! Deterministic worktree root normalization, write-task classification, and overlapping
//! directory/worktree conflict detection (Phase 2 Issue #31).
//!
//! Pure domain logic: performs NO filesystem, process, socket, database, or environment access.
//! Callers pass a read-only path canonicalizer and `.git` / `commondir` probe closure. This module
//! NEVER creates, modifies, or deletes any `git worktree` or directory.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::PermissionPolicy;
use crate::error::{ErrorCode, PatmatError};

/// Read-only filesystem probe outcome supplied by the caller when resolving Git worktree roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GitPathProbe {
    NotFound,
    Dir,
    /// Regular file contents (bounded by caller, e.g. <= 8 KiB for `.git` / `commondir`).
    File(String),
}

/// Canonicalized worktree and project identity derived from a spawn working directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeIdentity {
    pub normalized_cwd: String,
    pub project_root: String,
    pub worktree_root: String,
    pub is_git_worktree: bool,
}

/// Classification of whether a spawned sub-agent may modify files in its working tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskWriteMode {
    Write,
    ReadOnly,
}

impl TaskWriteMode {
    pub fn is_write(self) -> bool {
        self == TaskWriteMode::Write
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TaskWriteMode::Write => "write",
            TaskWriteMode::ReadOnly => "read_only",
        }
    }
}

/// Geometric relationship between two overlapping worktree/directory roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeOverlapKind {
    /// Identical normalized worktree root (e.g. same repo worktree across different subdirectories
    /// or symlinks, or identical non-Git directory).
    SameWorktree,
    /// Parent/child directory overlap (one root strictly contains the other).
    NestedDirectory,
}

impl WorktreeOverlapKind {
    pub fn as_str(self) -> &'static str {
        match self {
            WorktreeOverlapKind::SameWorktree => "same_worktree",
            WorktreeOverlapKind::NestedDirectory => "nested_directory",
        }
    }
}

/// Summary of an existing unreleased write-task reservation used for conflict detection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveWritePeer {
    pub reservation_id: String,
    pub state: String,
    pub kind: String,
    pub pane_id: Option<String>,
    pub child_instance_id: Option<String>,
    pub parent_instance_id: String,
    pub worktree_root: String,
}

/// One detected overlap between a new write task and an existing unreleased write task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorktreeConflict {
    pub overlap_kind: WorktreeOverlapKind,
    pub peer: ActiveWritePeer,
}

/// Lexically normalize an absolute path without touching the filesystem:
/// rejects empty strings, NUL bytes, and relative paths; resolves `.`, `..`, repeated separators,
/// and strips trailing separators except for filesystem roots (`/` on Unix, drive roots like
/// `C:\` or UNC share roots like `\\server\share\` on Windows).
pub fn normalize_lexical_path(raw: &str) -> Result<String, PatmatError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "Worktree path must be non-empty and must not contain NUL bytes.",
        )
        .with_stage("validation"));
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("Worktree path must be absolute: {trimmed}"),
        )
        .with_stage("validation"));
    }
    Ok(path_buf_to_clean_string(&lexical_normalize_buf(path)))
}

fn lexical_normalize_buf(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if out.file_name().is_some() {
                    out.pop();
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

fn path_buf_to_clean_string(path: &Path) -> String {
    let s = path.to_string_lossy();
    #[cfg(windows)]
    {
        let is_root_only = path
            .components()
            .all(|c| matches!(c, Component::Prefix(_) | Component::RootDir));
        if is_root_only {
            return s.into_owned();
        }
        s.trim_end_matches(['/', '\\']).to_string()
    }
    #[cfg(not(windows))]
    {
        if s.len() > 1 {
            s.trim_end_matches('/').to_string()
        } else if s.is_empty() {
            "/".to_string()
        } else {
            s.into_owned()
        }
    }
}

/// Parse the `gitdir: <path>` target from the first line of a `.git` file.
pub fn parse_gitdir_pointer(content: &str) -> Option<&str> {
    content
        .lines()
        .next()
        .and_then(|line| line.trim().strip_prefix("gitdir:"))
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\0'))
}

/// Resolve the canonical `(project_root, worktree_root, is_git_worktree)` identity for an
/// absolute `cwd` using caller-provided read-only `canonicalize` and `probe` callbacks.
///
/// - Main Git worktree (`.git` directory): `worktree_root == project_root == top-level dir`,
///   even when `cwd` is a nested subdirectory.
/// - Linked Git worktree (`.git` file with `gitdir:` whose target contains `commondir`):
///   `worktree_root == linked worktree top-level dir`, `project_root == shared repo root`.
/// - Git submodule / separate-git-dir without `commondir`: `worktree_root == project_root == dir`.
/// - Non-Git directory (or path inside `.git` metadata): `worktree_root == project_root == cwd`.
pub fn resolve_worktree_identity<C, F>(
    cwd: &str,
    canonicalize: &mut C,
    probe: &mut F,
) -> Result<WorktreeIdentity, PatmatError>
where
    C: FnMut(&Path) -> PathBuf,
    F: FnMut(&Path) -> GitPathProbe,
{
    let lex_cwd = normalize_lexical_path(cwd)?;
    let canon_cwd_buf = lexical_normalize_buf(&canonicalize(Path::new(&lex_cwd)));
    let normalized_cwd = path_buf_to_clean_string(&canon_cwd_buf);

    // Paths inside `.git` metadata directories are not treated as normal working-tree subdirs.
    if canon_cwd_buf
        .components()
        .any(|c| matches!(c, Component::Normal(seg) if seg == ".git"))
    {
        return Ok(WorktreeIdentity {
            project_root: normalized_cwd.clone(),
            worktree_root: normalized_cwd.clone(),
            normalized_cwd,
            is_git_worktree: false,
        });
    }

    let mut cur = Some(canon_cwd_buf.as_path());
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        match probe(&dot_git) {
            GitPathProbe::Dir => {
                let wt_buf = lexical_normalize_buf(&canonicalize(dir));
                let wt = path_buf_to_clean_string(&wt_buf);
                return Ok(WorktreeIdentity {
                    normalized_cwd,
                    project_root: wt.clone(),
                    worktree_root: wt,
                    is_git_worktree: true,
                });
            }
            GitPathProbe::File(content) => {
                if let Some(raw_gitdir) = parse_gitdir_pointer(&content) {
                    let wt_buf = lexical_normalize_buf(&canonicalize(dir));
                    let wt = path_buf_to_clean_string(&wt_buf);
                    let raw_gitdir_path = Path::new(raw_gitdir);
                    let joined_gitdir = if raw_gitdir_path.is_absolute() {
                        raw_gitdir_path.to_path_buf()
                    } else {
                        wt_buf.join(raw_gitdir_path)
                    };
                    let resolved_gitdir = lexical_normalize_buf(&canonicalize(&joined_gitdir));
                    let commondir_path = resolved_gitdir.join("commondir");
                    if let GitPathProbe::File(raw_common) = probe(&commondir_path) {
                        let trimmed_common = raw_common.trim();
                        if !trimmed_common.is_empty() && !trimmed_common.contains('\0') {
                            let common_p = Path::new(trimmed_common);
                            let joined_common = if common_p.is_absolute() {
                                common_p.to_path_buf()
                            } else {
                                resolved_gitdir.join(common_p)
                            };
                            let resolved_common =
                                lexical_normalize_buf(&canonicalize(&joined_common));
                            let project_buf =
                                if resolved_common.file_name().and_then(|n| n.to_str())
                                    == Some(".git")
                                {
                                    resolved_common
                                        .parent()
                                        .map(|p| lexical_normalize_buf(&canonicalize(p)))
                                        .unwrap_or(resolved_common)
                                } else {
                                    resolved_common
                                };
                            return Ok(WorktreeIdentity {
                                normalized_cwd,
                                project_root: path_buf_to_clean_string(&project_buf),
                                worktree_root: wt,
                                is_git_worktree: true,
                            });
                        }
                    }
                    // Submodule or separate-git-dir without `commondir`.
                    return Ok(WorktreeIdentity {
                        normalized_cwd,
                        project_root: wt.clone(),
                        worktree_root: wt,
                        is_git_worktree: true,
                    });
                }
            }
            GitPathProbe::NotFound => {}
        }
        cur = dir.parent();
    }

    Ok(WorktreeIdentity {
        project_root: normalized_cwd.clone(),
        worktree_root: normalized_cwd.clone(),
        normalized_cwd,
        is_git_worktree: false,
    })
}

/// Classify whether a spawn invocation is a write-capable task or a read-only task.
///
/// - Presets with [`PermissionPolicy::ReadOnly`] (e.g. built-in `review`) are always `ReadOnly`.
/// - Presets with [`PermissionPolicy::DefaultApproval`] (e.g. `implement`) or
///   [`PermissionPolicy::Elevated`] are `Write`.
/// - Direct spawns without a preset default to `Write` unless explicit read-only CLI flags are
///   present (e.g. Codex `-s read-only` / `--sandbox read-only` / `-c sandbox_mode=read-only`,
///   Claude `--permission-mode plan`, Gemini `--approval-mode plan`, or generic `--read-only`)
///   without conflicting write/bypass flags.
pub fn classify_spawn_write_mode(
    preset_permission: Option<PermissionPolicy>,
    kind: &str,
    cli_args: &[String],
) -> TaskWriteMode {
    if let Some(perm) = preset_permission {
        return match perm {
            PermissionPolicy::ReadOnly => TaskWriteMode::ReadOnly,
            PermissionPolicy::DefaultApproval | PermissionPolicy::Elevated => TaskWriteMode::Write,
        };
    }

    let mut saw_read_only = false;
    let mut saw_write_or_bypass = false;
    let mut i = 0;
    while i < cli_args.len() {
        let arg = cli_args[i].as_str();
        let lower = arg.to_ascii_lowercase();

        // Write / approval-bypass indicators override any read-only hint.
        if matches!(
            lower.as_str(),
            "-y" | "--yes"
                | "--yolo"
                | "--full-auto"
                | "--dangerously-skip-permissions"
                | "--dangerously-bypass-approvals-and-sandbox"
                | "--auto-edit"
        ) {
            saw_write_or_bypass = true;
            i += 1;
            continue;
        }

        if matches!(lower.as_str(), "--read-only" | "--readonly") {
            saw_read_only = true;
            i += 1;
            continue;
        }

        // Split `--flag=value` or `-s=value` forms.
        if let Some((flag, val)) = lower.split_once('=') {
            classify_flag_value_pair(
                kind,
                flag,
                val.trim_matches('"').trim_matches('\''),
                &mut saw_read_only,
                &mut saw_write_or_bypass,
            );
            i += 1;
            continue;
        }

        // Two-token `--flag value` / `-s value` / `-c key=value` forms.
        if matches!(
            lower.as_str(),
            "-s" | "--sandbox"
                | "--permission-mode"
                | "--approval-mode"
                | "--mode"
                | "-c"
                | "--config"
        ) {
            if let Some(next) = cli_args.get(i + 1) {
                let next_lower = next.to_ascii_lowercase();
                if matches!(lower.as_str(), "-c" | "--config") {
                    if let Some((cfg_k, cfg_v)) = next_lower.split_once('=') {
                        let clean_v = cfg_v.trim().trim_matches('"').trim_matches('\'');
                        if cfg_k.trim() == "sandbox_mode" {
                            if is_read_only_value(clean_v) {
                                saw_read_only = true;
                            } else if is_write_sandbox_value(clean_v) {
                                saw_write_or_bypass = true;
                            }
                        }
                    }
                } else {
                    classify_flag_value_pair(
                        kind,
                        &lower,
                        next_lower.trim_matches('"').trim_matches('\''),
                        &mut saw_read_only,
                        &mut saw_write_or_bypass,
                    );
                }
                i += 2;
                continue;
            }
        }

        i += 1;
    }

    if saw_read_only && !saw_write_or_bypass {
        TaskWriteMode::ReadOnly
    } else {
        TaskWriteMode::Write
    }
}

fn is_read_only_value(val: &str) -> bool {
    matches!(val, "read-only" | "read_only" | "readonly" | "plan")
}

fn is_write_sandbox_value(val: &str) -> bool {
    matches!(
        val,
        "workspace-write"
            | "workspace_write"
            | "danger-full-access"
            | "danger_full_access"
            | "accept-edits"
            | "acceptedits"
            | "bypasspermissions"
            | "bypass-permissions"
            | "yolo"
            | "auto_edit"
            | "auto-edit"
    )
}

fn classify_flag_value_pair(
    kind: &str,
    flag: &str,
    val: &str,
    saw_read_only: &mut bool,
    saw_write_or_bypass: &mut bool,
) {
    match flag {
        "-s" | "--sandbox" if kind == "codex" || kind.is_empty() => {
            if is_read_only_value(val) {
                *saw_read_only = true;
            } else if is_write_sandbox_value(val) {
                *saw_write_or_bypass = true;
            }
        }
        "--permission-mode" if kind == "claude" || kind.is_empty() => {
            if is_read_only_value(val) {
                *saw_read_only = true;
            } else if is_write_sandbox_value(val) {
                *saw_write_or_bypass = true;
            }
        }
        "--approval-mode" if kind == "gemini" || kind.is_empty() => {
            if is_read_only_value(val) {
                *saw_read_only = true;
            } else if is_write_sandbox_value(val) {
                *saw_write_or_bypass = true;
            }
        }
        "--mode" => {
            if is_read_only_value(val) {
                *saw_read_only = true;
            } else if is_write_sandbox_value(val) {
                *saw_write_or_bypass = true;
            }
        }
        "-c" | "--config" => {
            if let Some((cfg_k, cfg_v)) = val.split_once('=') {
                let clean_v = cfg_v.trim().trim_matches('"').trim_matches('\'');
                if cfg_k.trim() == "sandbox_mode" {
                    if is_read_only_value(clean_v) {
                        *saw_read_only = true;
                    } else if is_write_sandbox_value(clean_v) {
                        *saw_write_or_bypass = true;
                    }
                }
            }
        }
        _ => {}
    }
}

/// Detect whether two normalized absolute root paths overlap (exact match or parent/child
/// ancestor relationship). Uses strict path-component comparison so `/tmp/app` NEVER matches
/// `/tmp/app2` and `C:\app` NEVER matches `C:\app2`.
pub fn detect_root_overlap(root_a: &str, root_b: &str) -> Option<WorktreeOverlapKind> {
    let norm_a = normalize_lexical_path(root_a).ok()?;
    let norm_b = normalize_lexical_path(root_b).ok()?;
    let segs_a = normalized_overlap_components(&norm_a);
    let segs_b = normalized_overlap_components(&norm_b);
    if segs_a == segs_b {
        return Some(WorktreeOverlapKind::SameWorktree);
    }
    if is_strict_segment_prefix(&segs_a, &segs_b) || is_strict_segment_prefix(&segs_b, &segs_a) {
        return Some(WorktreeOverlapKind::NestedDirectory);
    }
    None
}

fn normalized_overlap_components(norm: &str) -> Vec<String> {
    Path::new(norm)
        .components()
        .map(|comp| {
            let raw = match comp {
                Component::Prefix(p) => p.as_os_str().to_string_lossy().into_owned(),
                Component::RootDir => {
                    #[cfg(windows)]
                    {
                        "\\".to_string()
                    }
                    #[cfg(not(windows))]
                    {
                        "/".to_string()
                    }
                }
                Component::CurDir => ".".to_string(),
                Component::ParentDir => "..".to_string(),
                Component::Normal(seg) => seg.to_string_lossy().into_owned(),
            };
            #[cfg(windows)]
            {
                raw.to_ascii_lowercase()
            }
            #[cfg(not(windows))]
            {
                raw
            }
        })
        .collect()
}

fn is_strict_segment_prefix(shorter: &[String], longer: &[String]) -> bool {
    shorter.len() < longer.len() && longer[..shorter.len()] == *shorter
}

/// Detect overlapping active/unreleased write-task reservations for a new spawn.
///
/// Read-only tasks (`TaskWriteMode::ReadOnly`, such as `--preset review`) NEVER produce write
/// overlap conflicts.
pub fn detect_worktree_conflicts(
    target_worktree_root: &str,
    mode: TaskWriteMode,
    active_write_peers: &[ActiveWritePeer],
) -> Vec<WorktreeConflict> {
    if mode != TaskWriteMode::Write {
        return Vec::new();
    }
    let mut conflicts = Vec::new();
    for peer in active_write_peers {
        if let Some(overlap_kind) = detect_root_overlap(target_worktree_root, &peer.worktree_root) {
            conflicts.push(WorktreeConflict {
                overlap_kind,
                peer: peer.clone(),
            });
        }
    }
    conflicts
}

/// Format a non-blocking, actionable worktree isolation warning containing the normalized
/// `worktree_root`, overlapping peers, explicit confirmation that pat&mat never auto-creates or
/// deletes worktrees, and a concrete `--cwd <worktree>` command example.
pub fn format_worktree_conflict_warning(
    target: &WorktreeIdentity,
    conflicts: &[WorktreeConflict],
    kind: &str,
    preset: Option<&str>,
) -> Option<String> {
    if conflicts.is_empty() {
        return None;
    }

    let has_same = conflicts
        .iter()
        .any(|c| c.overlap_kind == WorktreeOverlapKind::SameWorktree);
    let relation = if has_same {
        "same worktree"
    } else {
        "overlapping directory"
    };

    let peer_desc: Vec<String> = conflicts
        .iter()
        .take(3)
        .map(|c| {
            let loc = c
                .peer
                .pane_id
                .as_deref()
                .unwrap_or(c.peer.reservation_id.as_str());
            if c.peer.worktree_root == target.worktree_root {
                format!("{} ({}, {})", loc, c.peer.kind, c.peer.state)
            } else {
                format!(
                    "{} ({}, {}, root {})",
                    loc, c.peer.kind, c.peer.state, c.peer.worktree_root
                )
            }
        })
        .collect();
    let extra_note = if conflicts.len() > 3 {
        format!(" (+{} more)", conflicts.len() - 3)
    } else {
        String::new()
    };

    let dir_slug = Path::new(&target.worktree_root)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("work");
    let suggested_wt = format!("../{dir_slug}-wt");
    let spawn_subject = match preset {
        Some(p) => format!("--preset {p}"),
        None => kind.to_string(),
    };

    let example = if target.is_git_worktree {
        format!(
            "git worktree add {suggested_wt} -b <branch> && patmat spawn {spawn_subject} --cwd {suggested_wt} (using --cwd <worktree>)"
        )
    } else {
        format!("patmat spawn {spawn_subject} --cwd <worktree> (e.g. --cwd {suggested_wt})")
    };

    Some(format!(
        "Concurrent write tasks share the {relation} at {} (overlapping: {}{extra_note}). pat&mat does not automatically create or delete git worktrees; isolate parallel write tasks in a separate worktree, e.g. {example}.",
        target.worktree_root,
        peer_desc.join(", "),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn normalizes_lexical_paths_and_rejects_invalid_inputs() {
        #[cfg(not(windows))]
        {
            assert_eq!(
                normalize_lexical_path("/tmp/repo/a/../b/./").unwrap(),
                "/tmp/repo/b"
            );
            assert_eq!(normalize_lexical_path("/").unwrap(), "/");
            assert_eq!(normalize_lexical_path("///a//b///").unwrap(), "/a/b");
            assert_eq!(
                normalize_lexical_path("/tmp/bad\0path").unwrap_err().code,
                ErrorCode::InvalidArgument
            );
        }
        #[cfg(windows)]
        {
            assert_eq!(
                normalize_lexical_path(r"C:\tmp\repo\a\..\b\.\").unwrap(),
                r"C:\tmp\repo\b"
            );
            assert_eq!(normalize_lexical_path(r"C:\").unwrap(), r"C:\");
            assert_eq!(normalize_lexical_path("C:///a//b///").unwrap(), r"C:\a\b");
            assert_eq!(normalize_lexical_path(r"C:\..\a").unwrap(), r"C:\a");
            assert_eq!(
                normalize_lexical_path(r"\\server\share\repo\a\..\b\").unwrap(),
                r"\\server\share\repo\b"
            );
            assert_eq!(
                normalize_lexical_path(r"\\server\share\").unwrap(),
                r"\\server\share\"
            );
            assert_eq!(
                normalize_lexical_path(r"\root-relative").unwrap_err().code,
                ErrorCode::InvalidArgument
            );
            assert_eq!(
                normalize_lexical_path("C:drive-relative").unwrap_err().code,
                ErrorCode::InvalidArgument
            );
            assert_eq!(
                normalize_lexical_path("C:\\tmp\\bad\0path")
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidArgument
            );
        }
        assert_eq!(
            normalize_lexical_path("").unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            normalize_lexical_path("relative/path").unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn resolves_main_worktree_subdirs_linked_worktree_and_non_git() {
        #[cfg(not(windows))]
        let (
            tmp_prefix,
            real_prefix,
            repo_root,
            wt2_root,
            wt2_gitdir_line,
            sub_a_in,
            sub_b_in,
            wt2_in,
            plain_in,
            plain_out,
        ) = (
            "/tmp",
            "/private/tmp",
            "/private/tmp/repo",
            "/private/tmp/repo-wt2",
            "gitdir: /private/tmp/repo/.git/worktrees/repo-wt2\n",
            "/tmp/repo/crates/a",
            "/private/tmp/repo/crates/b",
            "/tmp/repo-wt2/src",
            "/tmp/plain/sub",
            "/private/tmp/plain/sub",
        );
        #[cfg(windows)]
        let (
            tmp_prefix,
            real_prefix,
            repo_root,
            wt2_root,
            wt2_gitdir_line,
            sub_a_in,
            sub_b_in,
            wt2_in,
            plain_in,
            plain_out,
        ) = (
            r"C:\tmp",
            r"C:\real\tmp",
            r"C:\real\tmp\repo",
            r"C:\real\tmp\repo-wt2",
            "gitdir: C:\\real\\tmp\\repo\\.git\\worktrees\\repo-wt2\n",
            r"C:\tmp\repo\crates\a",
            r"C:\real\tmp\repo\crates\b",
            r"C:\tmp\repo-wt2\src",
            r"C:\tmp\plain\sub",
            r"C:\real\tmp\plain\sub",
        );

        let mut fs_map: HashMap<PathBuf, GitPathProbe> = HashMap::new();
        // Main repo at `repo_root`
        fs_map.insert(Path::new(repo_root).join(".git"), GitPathProbe::Dir);
        // Linked worktree at `wt2_root` pointing into main repo's worktrees dir
        fs_map.insert(
            Path::new(wt2_root).join(".git"),
            GitPathProbe::File(wt2_gitdir_line.into()),
        );
        fs_map.insert(
            Path::new(repo_root)
                .join(".git")
                .join("worktrees")
                .join("repo-wt2")
                .join("commondir"),
            GitPathProbe::File("../..\n".into()),
        );

        let mut canon = |p: &Path| -> PathBuf {
            if let Ok(rest) = p.strip_prefix(tmp_prefix) {
                Path::new(real_prefix).join(rest)
            } else {
                p.to_path_buf()
            }
        };
        let mut probe =
            |p: &Path| -> GitPathProbe { fs_map.get(p).cloned().unwrap_or(GitPathProbe::NotFound) };

        // Two different subdirs (one via alias/symlink prefix) resolve to the EXACT same worktree root!
        let sub_a = resolve_worktree_identity(sub_a_in, &mut canon, &mut probe).unwrap();
        let sub_b = resolve_worktree_identity(sub_b_in, &mut canon, &mut probe).unwrap();
        assert!(sub_a.is_git_worktree);
        assert_eq!(sub_a.worktree_root, repo_root);
        assert_eq!(sub_a.project_root, repo_root);
        assert_eq!(sub_a.worktree_root, sub_b.worktree_root);
        assert_ne!(sub_a.normalized_cwd, sub_b.normalized_cwd);

        // Linked worktree has same `project_root`, DISTINCT `worktree_root`!
        let wt2 = resolve_worktree_identity(wt2_in, &mut canon, &mut probe).unwrap();
        assert!(wt2.is_git_worktree);
        assert_eq!(wt2.project_root, repo_root);
        assert_eq!(wt2.worktree_root, wt2_root);
        assert_eq!(
            detect_root_overlap(&sub_a.worktree_root, &wt2.worktree_root),
            None
        );

        // Non-git directory keeps its own normalized path.
        let plain = resolve_worktree_identity(plain_in, &mut canon, &mut probe).unwrap();
        assert!(!plain.is_git_worktree);
        assert_eq!(plain.worktree_root, plain_out);
    }

    #[test]
    fn overlap_detection_handles_same_nested_and_prefix_traps() {
        #[cfg(not(windows))]
        {
            assert_eq!(
                detect_root_overlap("/private/tmp/repo", "/private/tmp/repo/"),
                Some(WorktreeOverlapKind::SameWorktree)
            );
            assert_eq!(
                detect_root_overlap("/private/tmp/ws", "/private/tmp/ws/sub/a"),
                Some(WorktreeOverlapKind::NestedDirectory)
            );
            assert_eq!(
                detect_root_overlap("/private/tmp/ws/sub/a", "/private/tmp/ws"),
                Some(WorktreeOverlapKind::NestedDirectory)
            );
            // Shared string prefix MUST NOT false-positive!
            assert_eq!(
                detect_root_overlap("/private/tmp/app", "/private/tmp/app2"),
                None
            );
            assert_eq!(
                detect_root_overlap("/private/tmp/repo", "/private/tmp/repo-wt2"),
                None
            );
        }
        #[cfg(windows)]
        {
            assert_eq!(
                detect_root_overlap(r"C:\real\tmp\repo", r"c:\real\tmp\repo\"),
                Some(WorktreeOverlapKind::SameWorktree)
            );
            assert_eq!(
                detect_root_overlap(r"C:\real\tmp\ws", r"C:\real\tmp\ws\sub\a"),
                Some(WorktreeOverlapKind::NestedDirectory)
            );
            assert_eq!(
                detect_root_overlap(r"C:\real\tmp\ws\sub\a", r"C:\real\tmp\ws"),
                Some(WorktreeOverlapKind::NestedDirectory)
            );
            assert_eq!(
                detect_root_overlap(r"\\server\share\ws", r"\\server\share\ws\sub"),
                Some(WorktreeOverlapKind::NestedDirectory)
            );
            // Shared string prefix, different drives, or different UNC shares MUST NOT false-positive!
            assert_eq!(
                detect_root_overlap(r"C:\real\tmp\app", r"C:\real\tmp\app2"),
                None
            );
            assert_eq!(
                detect_root_overlap(r"C:\real\tmp\repo", r"D:\real\tmp\repo"),
                None
            );
            assert_eq!(
                detect_root_overlap(r"\\server\share\ws", r"\\server\other\ws"),
                None
            );
        }
    }

    #[test]
    fn classifies_write_vs_read_only_tasks_and_formats_warning_with_cwd_example() {
        assert_eq!(
            classify_spawn_write_mode(Some(PermissionPolicy::ReadOnly), "codex", &[]),
            TaskWriteMode::ReadOnly
        );
        assert_eq!(
            classify_spawn_write_mode(Some(PermissionPolicy::DefaultApproval), "codex", &[]),
            TaskWriteMode::Write
        );
        assert_eq!(
            classify_spawn_write_mode(None, "codex", &[]),
            TaskWriteMode::Write
        );
        assert_eq!(
            classify_spawn_write_mode(None, "codex", &["-s".into(), "read-only".into()]),
            TaskWriteMode::ReadOnly
        );
        assert_eq!(
            classify_spawn_write_mode(None, "claude", &["--permission-mode".into(), "plan".into()]),
            TaskWriteMode::ReadOnly
        );
        // Bypass flag overrides read-only hint!
        assert_eq!(
            classify_spawn_write_mode(
                None,
                "claude",
                &[
                    "--permission-mode".into(),
                    "plan".into(),
                    "--dangerously-skip-permissions".into()
                ]
            ),
            TaskWriteMode::Write
        );

        #[cfg(not(windows))]
        let (myrepo, myrepo_sub) = ("/private/tmp/myrepo", "/private/tmp/myrepo/crates/sub");
        #[cfg(windows)]
        let (myrepo, myrepo_sub) = (r"C:\real\tmp\myrepo", r"C:\real\tmp\myrepo\crates\sub");

        let peers = vec![ActiveWritePeer {
            reservation_id: "res_11111111111111111111111111111111".into(),
            state: "active".into(),
            kind: "codex".into(),
            pane_id: Some("w1:p2".into()),
            child_instance_id: Some("i_child1".into()),
            parent_instance_id: "i_parent1".into(),
            worktree_root: myrepo.into(),
        }];

        // Read-only review task in same worktree produces ZERO conflicts.
        assert!(detect_worktree_conflicts(myrepo, TaskWriteMode::ReadOnly, &peers).is_empty());

        // Write task in same worktree produces conflict & actionable `--cwd <worktree>` warning.
        let conflicts = detect_worktree_conflicts(myrepo, TaskWriteMode::Write, &peers);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].overlap_kind, WorktreeOverlapKind::SameWorktree);

        let target = WorktreeIdentity {
            normalized_cwd: myrepo_sub.into(),
            project_root: myrepo.into(),
            worktree_root: myrepo.into(),
            is_git_worktree: true,
        };
        let warn =
            format_worktree_conflict_warning(&target, &conflicts, "codex", Some("implement"))
                .unwrap();
        assert!(warn.contains(myrepo));
        assert!(warn.contains("--cwd <worktree>"));
        assert!(warn.contains("--cwd ../myrepo-wt"));
        assert!(warn.contains("does not automatically create or delete git worktrees"));
    }
}
