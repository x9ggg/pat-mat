//! Main Agent long-term card persistence (`long_term_cards` table, Phase 2 Issue #22).
//!
//! Hard invariants:
//! - Strictly keyed by canonicalized `(project_root, worktree_root, kind)` so separate Git
//!   worktrees of the same repository and separate CLIs never collide.
//! - Exempt from `Store::run_cleanup` auto-expiration (only explicitly written via `--remember`
//!   and cleared via `--forget`).
//! - NEVER stores ephemeral `doing`, `instance_id`, or open requests.
//! - Sub-agents (authoritatively identified via `spawn_relations` and unreleased
//!   `spawn_reservations`) are strictly forbidden from reading, writing, restoring, or forgetting
//!   long-term cards.

use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use patmat_core::address::{validate_display_name, validate_full_name};
use patmat_core::error::{ErrorCode, PatmatError, validate_persisted_outcome_json};
use patmat_core::identity::{Incarnation, normalize_process_name, recognize_agent_name};
use patmat_core::ids::{IdKind, format_id};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::{InstanceRecord, Store, is_herdr_codex_spawn_upgrade, store_err};

/// Maximum bytes read when inspecting a `.git` file or `commondir` file.
const MAX_GIT_POINTER_BYTES: u64 = 8 * 1024;

/// Canonical key for `long_term_cards`: `(project_root, worktree_root, kind)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LongTermCardKey {
    pub project_root: String,
    pub worktree_root: String,
    pub kind: String,
}

impl LongTermCardKey {
    /// Resolve a canonical `(project_root, worktree_root, kind)` key from an agent's working
    /// directory and CLI kind without spawning any subprocesses.
    ///
    /// - Resolves symlinks and lexically normalizes `.` / `..` / trailing slashes.
    /// - For a Git main worktree, both `project_root` and `worktree_root` equal the canonical
    ///   worktree top-level directory (even when `cwd` is a subdirectory).
    /// - For a linked Git worktree (`.git` file pointing to `gitdir` with a `commondir` file),
    ///   `worktree_root` is the linked worktree top-level directory and `project_root` is the shared
    ///   repository root (parent of common `.git` dir, or the bare repository path).
    /// - For a submodule (`.git` file without `commondir`) or non-Git directory, `project_root`
    ///   equals `worktree_root`.
    /// - `kind` is normalized to its canonical agent name (e.g. `claude-code` -> `claude`).
    pub fn resolve_from_cwd(cwd: &str, kind: &str) -> Result<Self, PatmatError> {
        let trimmed_cwd = cwd.trim();
        if trimmed_cwd.is_empty() || trimmed_cwd.contains('\0') {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "Long-term card requires a non-empty working directory without NUL bytes.",
            )
            .with_stage("validation"));
        }
        let raw_path = Path::new(trimmed_cwd);
        if !raw_path.is_absolute() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Long-term card working directory must be an absolute path: {trimmed_cwd}"),
            )
            .with_stage("validation"));
        }
        let canonical_kind = canonicalize_card_kind(kind)?;
        let canon_cwd = canonicalize_best_effort(raw_path);
        let (project_root_pb, worktree_root_pb) = detect_git_roots(&canon_cwd);
        let project_root = path_to_key_string(&project_root_pb)?;
        let worktree_root = path_to_key_string(&worktree_root_pb)?;
        Ok(LongTermCardKey {
            project_root,
            worktree_root,
            kind: canonical_kind,
        })
    }

    /// Construct a key from already-resolved components (validating non-empty fields and
    /// canonicalizing `kind`).
    pub fn from_parts(
        project_root: &str,
        worktree_root: &str,
        kind: &str,
    ) -> Result<Self, PatmatError> {
        let p = project_root.trim();
        let w = worktree_root.trim();
        if p.is_empty() || w.is_empty() || p.contains('\0') || w.contains('\0') {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "Long-term card project_root and worktree_root must be non-empty.",
            )
            .with_stage("validation"));
        }
        Ok(LongTermCardKey {
            project_root: p.to_string(),
            worktree_root: w.to_string(),
            kind: canonicalize_card_kind(kind)?,
        })
    }
}

/// Canonicalize an agent CLI kind string for `long_term_cards.kind`.
pub fn canonicalize_card_kind(kind: &str) -> Result<String, PatmatError> {
    let trimmed = kind.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "Long-term card agent kind must be non-empty.",
        )
        .with_stage("validation"));
    }
    let normalized = recognize_agent_name(trimmed)
        .map(str::to_string)
        .unwrap_or_else(|| normalize_process_name(trimmed));
    if normalized.is_empty() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("Invalid agent kind for long-term card: {kind}"),
        )
        .with_stage("validation"));
    }
    Ok(normalized)
}

/// One persisted Main Agent long-term card row from `long_term_cards` (#22).
///
/// Intentionally NEVER contains `doing`, `instance_id`, or open request data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LongTermCardRecord {
    pub project_root: String,
    pub worktree_root: String,
    pub kind: String,
    pub full_name: String,
    pub short: Option<String>,
    pub role: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Optional long-term card write committed atomically alongside a `card` operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LongTermCardMutation<'a> {
    Upsert {
        key: &'a LongTermCardKey,
        full_name: &'a str,
        short: Option<&'a str>,
        role: Option<&'a str>,
    },
    Forget {
        key: &'a LongTermCardKey,
    },
}

/// Classification of what `Store::reconcile_instance_with_status` did for a pane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstanceReconcileStatus {
    /// Matched an existing live row (same kind + incarnation, or pre-turn-1 herdr codex upgrade).
    Existing,
    /// Inserted a brand-new live instance where no live row previously existed on this pane.
    Created,
    /// Ended a prior live instance on this pane (different kind/incarnation) and created a new one.
    Replaced { previous_instance_id: String },
}

impl InstanceReconcileStatus {
    /// True when this reconciliation created a fresh `instance_id` (`Created` or `Replaced`).
    pub fn is_new(&self) -> bool {
        !matches!(self, InstanceReconcileStatus::Existing)
    }

    /// True when a prior live instance on the same pane was ended and replaced.
    pub fn is_replaced(&self) -> bool {
        matches!(self, InstanceReconcileStatus::Replaced { .. })
    }
}

fn path_to_key_string(path: &Path) -> Result<String, PatmatError> {
    let s = path.to_str().ok_or_else(|| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            "Long-term card path must be valid UTF-8.",
        )
        .with_stage("validation")
    })?;
    if s.len() > 1 {
        Ok(s.trim_end_matches('/').to_string())
    } else {
        Ok(s.to_string())
    }
}

/// Lexically resolve `.` and `..` without touching the filesystem.
fn lexical_normalize(path: &Path) -> PathBuf {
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

/// Canonicalize `path` via `fs::canonicalize` when it exists; otherwise canonicalize the deepest
/// existing ancestor (so macOS `/tmp/...` and `/private/tmp/...` agree even for synthetic test
/// directories) and re-append the lexically normalized suffix.
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let normalized = lexical_normalize(path);
    if let Ok(canon) = fs::canonicalize(&normalized) {
        return canon;
    }
    let mut existing = normalized.as_path();
    let mut suffix: Vec<&OsStr> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(existing) {
            let mut full = canon;
            for seg in suffix.into_iter().rev() {
                full.push(seg);
            }
            return lexical_normalize(&full);
        }
        match (existing.file_name(), existing.parent()) {
            (Some(name), Some(parent)) => {
                suffix.push(name);
                existing = parent;
            }
            _ => return normalized,
        }
    }
}

fn read_small_text(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut limited = file.take(MAX_GIT_POINTER_BYTES);
    let mut buf = String::new();
    limited.read_to_string(&mut buf).ok()?;
    Some(buf)
}

/// Walk up from canonicalized `cwd` to locate the Git worktree root and shared project root.
/// Returns `(project_root, worktree_root)`.
fn detect_git_roots(canon_cwd: &Path) -> (PathBuf, PathBuf) {
    // If `cwd` itself lies inside a `.git` metadata directory, do not treat its parent as a worktree.
    if canon_cwd
        .components()
        .any(|c| matches!(c, Component::Normal(seg) if seg == OsStr::new(".git")))
    {
        return (canon_cwd.to_path_buf(), canon_cwd.to_path_buf());
    }

    let mut cur = Some(canon_cwd);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if let Ok(meta) = fs::metadata(&dot_git) {
            if meta.is_dir() {
                let wt = canonicalize_best_effort(dir);
                return (wt.clone(), wt);
            }
            if meta.is_file() {
                if let Some(content) = read_small_text(&dot_git) {
                    if let Some(raw_gitdir) = content
                        .lines()
                        .next()
                        .and_then(|line| line.trim().strip_prefix("gitdir:"))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let wt = canonicalize_best_effort(dir);
                        let raw_gitdir_path = Path::new(raw_gitdir);
                        let resolved_gitdir = if raw_gitdir_path.is_absolute() {
                            canonicalize_best_effort(raw_gitdir_path)
                        } else {
                            canonicalize_best_effort(&wt.join(raw_gitdir_path))
                        };
                        let commondir_path = resolved_gitdir.join("commondir");
                        if commondir_path.is_file() {
                            if let Some(raw_common) = read_small_text(&commondir_path)
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                            {
                                let common_p = Path::new(&raw_common);
                                let resolved_common = if common_p.is_absolute() {
                                    canonicalize_best_effort(common_p)
                                } else {
                                    canonicalize_best_effort(&resolved_gitdir.join(common_p))
                                };
                                let project_root =
                                    if resolved_common.file_name() == Some(OsStr::new(".git")) {
                                        resolved_common
                                            .parent()
                                            .map(canonicalize_best_effort)
                                            .unwrap_or(resolved_common)
                                    } else {
                                        resolved_common
                                    };
                                return (project_root, wt);
                            }
                        }
                        // Submodule or separate-git-dir without `commondir`: scoped to its own root.
                        return (wt.clone(), wt);
                    }
                }
            }
        }
        cur = dir.parent();
    }

    (canon_cwd.to_path_buf(), canon_cwd.to_path_buf())
}

fn decode_long_term_card_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LongTermCardRecord> {
    Ok(LongTermCardRecord {
        project_root: row.get(0)?,
        worktree_root: row.get(1)?,
        kind: row.get(2)?,
        full_name: row.get(3)?,
        short: row.get(4)?,
        role: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

fn validate_long_term_card_fields<'a>(
    full_name: &str,
    short: Option<&'a str>,
) -> Result<Option<&'a str>, PatmatError> {
    validate_full_name(full_name)?;
    let clean_short = short.filter(|s| !s.is_empty());
    if let Some(s) = clean_short {
        validate_display_name(s)?;
    }
    Ok(clean_short)
}

fn is_sub_agent_in_conn(
    conn: &rusqlite::Connection,
    schema_version: i64,
    instance_id: &str,
    session_id: &str,
    pane_id: &str,
) -> Result<bool, PatmatError> {
    let in_relations: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM spawn_relations WHERE child_instance_id = ?1 LIMIT 1",
            params![instance_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("check spawn_relations sub-agent isolation: {e}"),
            )
        })?;
    if in_relations.is_some() {
        return Ok(true);
    }

    if schema_version >= 2 {
        let in_reservations: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM spawn_reservations
                 WHERE released_at IS NULL
                   AND (child_instance_id = ?1 OR (session_id = ?2 AND pane_id = ?3))
                 LIMIT 1",
                params![instance_id, session_id, pane_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check spawn_reservations sub-agent isolation: {e}"),
                )
            })?;
        if in_reservations.is_some() {
            return Ok(true);
        }
    }

    Ok(false)
}

fn is_sub_agent_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    instance_id: &str,
    session_id: &str,
    pane_id: &str,
) -> Result<bool, PatmatError> {
    is_sub_agent_in_conn(tx, schema_version, instance_id, session_id, pane_id)
}

fn upsert_long_term_card_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    key: &LongTermCardKey,
    full_name: &str,
    short: Option<&str>,
    role: Option<&str>,
    now_ms: i64,
) -> Result<LongTermCardRecord, PatmatError> {
    if schema_version < 2 {
        return Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "long_term_cards table requires schema v2",
        )
        .with_stage("store"));
    }
    let clean_short = validate_long_term_card_fields(full_name, short)?;
    let clean_role = role.filter(|s| !s.is_empty());

    tx.execute(
        "INSERT INTO long_term_cards (
            project_root, worktree_root, kind, full_name, short, role, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
         ON CONFLICT(project_root, worktree_root, kind) DO UPDATE SET
            full_name = excluded.full_name,
            short = excluded.short,
            role = excluded.role,
            updated_at = excluded.updated_at",
        params![
            key.project_root,
            key.worktree_root,
            key.kind,
            full_name,
            clean_short,
            clean_role,
            now_ms
        ],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("upsert long_term_card: {e}"),
        )
    })?;

    tx.query_row(
        "SELECT project_root, worktree_root, kind, full_name, short, role, created_at, updated_at
         FROM long_term_cards
         WHERE project_root = ?1 AND worktree_root = ?2 AND kind = ?3",
        params![key.project_root, key.worktree_root, key.kind],
        decode_long_term_card_row,
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("read back upserted long_term_card: {e}"),
        )
    })
}

fn delete_long_term_card_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    key: &LongTermCardKey,
) -> Result<bool, PatmatError> {
    if schema_version < 2 {
        return Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "long_term_cards table requires schema v2",
        )
        .with_stage("store"));
    }
    let changed = tx
        .execute(
            "DELETE FROM long_term_cards
             WHERE project_root = ?1 AND worktree_root = ?2 AND kind = ?3",
            params![key.project_root, key.worktree_root, key.kind],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("delete long_term_card: {e}"),
            )
        })?;
    Ok(changed > 0)
}

impl Store {
    /// Reconcile a live verified agent on `(session_id, pane_id)` and report whether the instance
    /// was matched (`Existing`), newly created (`Created`), or replaced a prior live instance on
    /// the same pane (`Replaced`).
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_instance_with_status(
        &mut self,
        session_id: &str,
        pane_id: &str,
        kind: &str,
        incarnation: &Incarnation,
        current_name: Option<&str>,
        now_ms: i64,
        new_random: impl FnOnce() -> [u8; 16],
    ) -> Result<(InstanceRecord, InstanceReconcileStatus), PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("instance tx: {e}")))?;

        let existing: Option<(String, String, String, String, i64)> = tx
            .query_row(
                "SELECT instance_id, kind, incarnation_kind, incarnation_value, first_seen_at
                 FROM instances
                 WHERE session_id = ?1 AND pane_id = ?2 AND ended_at IS NULL",
                params![session_id, pane_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select instance: {e}")))?;

        let (record, status) = match existing {
            Some((id, old_kind, old_inc_kind, old_inc_val, first_seen_at))
                if old_kind == kind
                    && old_inc_kind == incarnation.kind
                    && old_inc_val == incarnation.value =>
            {
                tx.execute(
                    "UPDATE instances SET current_name = ?1, last_seen_at = ?2 WHERE instance_id = ?3",
                    params![current_name, now_ms, id],
                )
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("update instance: {e}")))?;
                (
                    InstanceRecord {
                        instance_id: id,
                        session_id: session_id.to_string(),
                        pane_id: pane_id.to_string(),
                        kind: kind.to_string(),
                        incarnation_kind: incarnation.kind.clone(),
                        incarnation_value: incarnation.value.clone(),
                        current_name: current_name.map(str::to_string),
                        first_seen_at,
                        last_seen_at: now_ms,
                        ended_at: None,
                    },
                    InstanceReconcileStatus::Existing,
                )
            }
            Some((id, old_kind, old_inc_kind, old_inc_val, first_seen_at))
                if is_herdr_codex_spawn_upgrade(
                    &tx,
                    session_id,
                    &old_kind,
                    &old_inc_kind,
                    &old_inc_val,
                    kind,
                    incarnation,
                )? =>
            {
                tx.execute(
                    "UPDATE instances
                     SET incarnation_kind = ?1, incarnation_value = ?2, current_name = ?3, last_seen_at = ?4
                     WHERE instance_id = ?5",
                    params![
                        incarnation.kind,
                        incarnation.value,
                        current_name,
                        now_ms,
                        id
                    ],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("upgrade spawn instance: {e}"),
                    )
                })?;
                (
                    InstanceRecord {
                        instance_id: id,
                        session_id: session_id.to_string(),
                        pane_id: pane_id.to_string(),
                        kind: kind.to_string(),
                        incarnation_kind: incarnation.kind.clone(),
                        incarnation_value: incarnation.value.clone(),
                        current_name: current_name.map(str::to_string),
                        first_seen_at,
                        last_seen_at: now_ms,
                        ended_at: None,
                    },
                    InstanceReconcileStatus::Existing,
                )
            }
            Some((old_id, _, _, _, _)) => {
                tx.execute(
                    "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                    params![now_ms, old_id],
                )
                .map_err(|e| {
                    store_err(ErrorCode::StoreFailure, format!("end old instance: {e}"))
                })?;
                let id = format_id(IdKind::Instance, new_random());
                tx.execute(
                    "INSERT INTO instances (instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at, ended_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
                    params![id, session_id, pane_id, kind, incarnation.kind, incarnation.value, current_name, now_ms, now_ms],
                )
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert replacement instance: {e}")))?;
                (
                    InstanceRecord {
                        instance_id: id,
                        session_id: session_id.to_string(),
                        pane_id: pane_id.to_string(),
                        kind: kind.to_string(),
                        incarnation_kind: incarnation.kind.clone(),
                        incarnation_value: incarnation.value.clone(),
                        current_name: current_name.map(str::to_string),
                        first_seen_at: now_ms,
                        last_seen_at: now_ms,
                        ended_at: None,
                    },
                    InstanceReconcileStatus::Replaced {
                        previous_instance_id: old_id,
                    },
                )
            }
            None => {
                let id = format_id(IdKind::Instance, new_random());
                tx.execute(
                    "INSERT INTO instances (instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at, ended_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
                    params![id, session_id, pane_id, kind, incarnation.kind, incarnation.value, current_name, now_ms, now_ms],
                )
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert instance: {e}")))?;
                (
                    InstanceRecord {
                        instance_id: id,
                        session_id: session_id.to_string(),
                        pane_id: pane_id.to_string(),
                        kind: kind.to_string(),
                        incarnation_kind: incarnation.kind.clone(),
                        incarnation_value: incarnation.value.clone(),
                        current_name: current_name.map(str::to_string),
                        first_seen_at: now_ms,
                        last_seen_at: now_ms,
                        ended_at: None,
                    },
                    InstanceReconcileStatus::Created,
                )
            }
        };

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit instance: {e}")))?;
        Ok((record, status))
    }

    /// Authoritatively check whether `(instance_id, session_id, pane_id)` belongs to a sub-agent
    /// via `spawn_relations` or an unreleased `spawn_reservations` row (ADR 0006, Issue #22).
    /// Strictly read-only.
    pub fn is_sub_agent_instance(
        &self,
        instance_id: &str,
        session_id: &str,
        pane_id: &str,
    ) -> Result<bool, PatmatError> {
        is_sub_agent_in_conn(
            &self.conn,
            self.schema_version,
            instance_id,
            session_id,
            pane_id,
        )
    }

    /// Strictly read-only check whether `instance_id` has already completed a `card` operation
    /// (optionally excluding `exclude_op_id`, e.g. the currently executing card operation).
    pub fn has_completed_card_operation(
        &self,
        instance_id: &str,
        exclude_op_id: Option<&str>,
    ) -> Result<bool, PatmatError> {
        let found: Option<i64> = match exclude_op_id {
            Some(ex) => self
                .conn
                .query_row(
                    "SELECT 1 FROM operations
                     WHERE principal_id = ?1
                       AND method = 'card'
                       AND state = 'completed'
                       AND operation_id != ?2
                     LIMIT 1",
                    params![instance_id, ex],
                    |row| row.get(0),
                )
                .optional(),
            None => self
                .conn
                .query_row(
                    "SELECT 1 FROM operations
                     WHERE principal_id = ?1
                       AND method = 'card'
                       AND state = 'completed'
                     LIMIT 1",
                    params![instance_id],
                    |row| row.get(0),
                )
                .optional(),
        }
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("check completed card operations: {e}"),
            )
        })?;
        Ok(found.is_some())
    }

    /// Persist an updated `instances.current_name` after an automatic long-term card restore or
    /// default-name fallback during roster reconciliation.
    pub fn update_instance_current_name(
        &mut self,
        instance_id: &str,
        current_name: &str,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("update_instance_current_name tx: {e}"),
                )
            })?;
        tx.execute(
            "UPDATE instances SET current_name = ?1, last_seen_at = ?2 WHERE instance_id = ?3",
            params![current_name, now_ms, instance_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("update instance current_name: {e}"),
            )
        })?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit instance current_name: {e}"),
            )
        })?;
        Ok(())
    }

    /// Look up one saved Main Agent long-term card by canonical `(project_root, worktree_root, kind)`.
    /// Strictly read-only.
    pub fn get_long_term_card(
        &self,
        key: &LongTermCardKey,
    ) -> Result<Option<LongTermCardRecord>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT project_root, worktree_root, kind, full_name, short, role, created_at, updated_at
                 FROM long_term_cards
                 WHERE project_root = ?1 AND worktree_root = ?2 AND kind = ?3",
                params![key.project_root, key.worktree_root, key.kind],
                decode_long_term_card_row,
            )
            .optional()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select long_term_card: {e}")))
    }

    /// Explicitly insert or overwrite a Main Agent long-term card (`--remember`).
    /// Never stores `doing`, `instance_id`, or open requests.
    pub fn upsert_long_term_card(
        &mut self,
        key: &LongTermCardKey,
        full_name: &str,
        short: Option<&str>,
        role: Option<&str>,
        now_ms: i64,
    ) -> Result<LongTermCardRecord, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("upsert_long_term_card tx: {e}"),
                )
            })?;
        let rec = upsert_long_term_card_in_tx(
            &tx,
            self.schema_version,
            key,
            full_name,
            short,
            role,
            now_ms,
        )?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit upsert_long_term_card: {e}"),
            )
        })?;
        Ok(rec)
    }

    /// Explicitly forget a saved Main Agent long-term card (`--forget`).
    /// Returns `Ok(true)` if a row existed and was deleted, `Ok(false)` if none existed.
    pub fn delete_long_term_card(&mut self, key: &LongTermCardKey) -> Result<bool, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("delete_long_term_card tx: {e}"),
                )
            })?;
        let deleted = delete_long_term_card_in_tx(&tx, self.schema_version, key)?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit delete_long_term_card: {e}"),
            )
        })?;
        Ok(deleted)
    }

    /// List all saved Main Agent long-term cards in deterministic key order. Strictly read-only.
    pub fn list_long_term_cards(&self) -> Result<Vec<LongTermCardRecord>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT project_root, worktree_root, kind, full_name, short, role, created_at, updated_at
                 FROM long_term_cards
                 ORDER BY project_root ASC, worktree_root ASC, kind ASC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare list_long_term_cards: {e}"),
                )
            })?;
        let rows = stmt.query_map([], decode_long_term_card_row).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("query long_term_cards: {e}"),
            )
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode long_term_card row: {e}"),
                )
            })?);
        }
        Ok(out)
    }

    /// Atomically commit `instances.current_name` (when `Some`), optional `long_term_cards`
    /// mutation (`--remember` or `--forget`, re-verifying non-sub-agent status inside the
    /// immediate write transaction), and `operations.state = 'completed'`.
    ///
    /// `make_outcome` receives `acted: bool` (always `true` for `Upsert`/`None`, or whether a row
    /// was deleted for `Forget`) so the exact `CardResult` JSON is atomically recorded in
    /// `operations.outcome_json` for idempotent replay.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_card_update_with_long_term<F>(
        &mut self,
        operation_id: &str,
        instance_id: &str,
        session_id: &str,
        pane_id: &str,
        current_name: Option<&str>,
        mutation: Option<LongTermCardMutation<'_>>,
        now_ms: i64,
        make_outcome: F,
    ) -> Result<bool, PatmatError>
    where
        F: FnOnce(bool) -> Result<String, PatmatError>,
    {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("complete_card_with_long_term tx: {e}"),
                )
            })?;

        let acted = match mutation {
            Some(LongTermCardMutation::Upsert {
                key,
                full_name,
                short,
                role,
            }) => {
                if is_sub_agent_in_tx(&tx, self.schema_version, instance_id, session_id, pane_id)? {
                    return Err(PatmatError::new(
                        ErrorCode::NotAuthorized,
                        "Sub-agents cannot remember or forget long-term cards; only Main Agents may manage long-term cards.",
                    )
                    .with_stage("auth"));
                }
                let _ = upsert_long_term_card_in_tx(
                    &tx,
                    self.schema_version,
                    key,
                    full_name,
                    short,
                    role,
                    now_ms,
                )?;
                true
            }
            Some(LongTermCardMutation::Forget { key }) => {
                if is_sub_agent_in_tx(&tx, self.schema_version, instance_id, session_id, pane_id)? {
                    return Err(PatmatError::new(
                        ErrorCode::NotAuthorized,
                        "Sub-agents cannot remember or forget long-term cards; only Main Agents may manage long-term cards.",
                    )
                    .with_stage("auth"));
                }
                delete_long_term_card_in_tx(&tx, self.schema_version, key)?
            }
            None => false,
        };

        let outcome_json = make_outcome(acted)?;
        validate_persisted_outcome_json(&outcome_json)?;

        let inst_rows = match current_name {
            Some(name) => tx.execute(
                "UPDATE instances SET current_name = ?1, last_seen_at = ?2 WHERE instance_id = ?3",
                params![name, now_ms, instance_id],
            ),
            None => tx.execute(
                "UPDATE instances SET last_seen_at = ?1 WHERE instance_id = ?2",
                params![now_ms, instance_id],
            ),
        }
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("update instance card state: {e}"),
            )
        })?;
        if inst_rows != 1 {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("expected 1 instance row for {instance_id}, updated {inst_rows}"),
            ));
        }

        let op_rows = tx
            .execute(
                "UPDATE operations SET state = 'completed', outcome_json = ?1, updated_at = ?2 WHERE operation_id = ?3",
                params![outcome_json, now_ms, operation_id],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("complete card op: {e}")))?;
        if op_rows != 1 {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("expected 1 operation row for {operation_id}, updated {op_rows}"),
            ));
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit card update with long-term card: {e}"),
            )
        })?;
        Ok(acted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    use patmat_core::identity::HostKind;
    use tempfile::TempDir;

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "patmat-test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "patmat-test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn canonical_key_isolates_git_worktrees_and_cli_kinds_and_resolves_symlinks() {
        let tmp = TempDir::new().unwrap();
        let main_repo = tmp.path().join("payments");
        let wt_dir = tmp.path().join("payments-wt-auth");
        let link_wt = tmp.path().join("link-to-wt");
        let non_git = tmp.path().join("plain-dir");
        fs::create_dir_all(main_repo.join("src/nested")).unwrap();
        fs::create_dir_all(&non_git).unwrap();

        run_git(&main_repo, &["init", "-b", "main"]);
        fs::write(main_repo.join("README.md"), "payments\n").unwrap();
        run_git(&main_repo, &["add", "README.md"]);
        run_git(&main_repo, &["commit", "-m", "init"]);
        run_git(
            &main_repo,
            &[
                "worktree",
                "add",
                "-b",
                "feat-auth",
                wt_dir.to_str().unwrap(),
            ],
        );
        fs::create_dir_all(wt_dir.join("pkg/sub")).unwrap();
        symlink(&wt_dir, &link_wt).unwrap();

        let canon_main = fs::canonicalize(&main_repo).unwrap();
        let canon_wt = fs::canonicalize(&wt_dir).unwrap();
        let canon_non_git = fs::canonicalize(&non_git).unwrap();

        // Subdirectory inside main worktree matches main worktree root; CLI aliases canonicalize.
        let k_main_root =
            LongTermCardKey::resolve_from_cwd(main_repo.to_str().unwrap(), "claude").unwrap();
        let k_main_sub = LongTermCardKey::resolve_from_cwd(
            main_repo.join("src/nested").to_str().unwrap(),
            "claude-code",
        )
        .unwrap();
        assert_eq!(k_main_root, k_main_sub);
        assert_eq!(k_main_root.project_root, canon_main.to_str().unwrap());
        assert_eq!(k_main_root.worktree_root, canon_main.to_str().unwrap());
        assert_eq!(k_main_root.kind, "claude");

        // Linked worktree shares project_root with main repo but has distinct worktree_root.
        let k_wt = LongTermCardKey::resolve_from_cwd(wt_dir.to_str().unwrap(), "claude").unwrap();
        let k_wt_sub =
            LongTermCardKey::resolve_from_cwd(wt_dir.join("pkg/sub").to_str().unwrap(), "claude")
                .unwrap();
        let k_wt_link =
            LongTermCardKey::resolve_from_cwd(link_wt.to_str().unwrap(), "CLAUDE").unwrap();
        assert_eq!(k_wt, k_wt_sub);
        assert_eq!(k_wt, k_wt_link);
        assert_eq!(k_wt.project_root, canon_main.to_str().unwrap());
        assert_eq!(k_wt.worktree_root, canon_wt.to_str().unwrap());
        assert_ne!(k_main_root, k_wt);

        // Different CLI kind in same worktree is isolated.
        let k_wt_codex =
            LongTermCardKey::resolve_from_cwd(wt_dir.to_str().unwrap(), "codex").unwrap();
        assert_ne!(k_wt, k_wt_codex);
        assert_eq!(k_wt_codex.kind, "codex");

        // Non-git directory uses its own canonical root for both project_root and worktree_root.
        let k_plain = LongTermCardKey::resolve_from_cwd(
            &format!("{}/", non_git.to_str().unwrap()),
            "antigravity-cli",
        )
        .unwrap();
        assert_eq!(k_plain.project_root, canon_non_git.to_str().unwrap());
        assert_eq!(k_plain.worktree_root, canon_non_git.to_str().unwrap());
        assert_eq!(k_plain.kind, "agy");

        // Invalid paths/kinds fail closed.
        assert_eq!(
            LongTermCardKey::resolve_from_cwd("relative/path", "claude")
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            LongTermCardKey::resolve_from_cwd("", "claude")
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            LongTermCardKey::resolve_from_cwd("/tmp/demo", "")
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn long_term_cards_crud_overwrite_forget_and_cleanup_exemption() {
        let tmp = TempDir::new().unwrap();
        let mut store = Store::open(tmp.path(), 1_000).unwrap();

        let k_main = LongTermCardKey::from_parts("/repo", "/repo", "claude").unwrap();
        let k_wt = LongTermCardKey::from_parts("/repo", "/repo-wt2", "claude").unwrap();
        let k_codex = LongTermCardKey::from_parts("/repo", "/repo", "codex").unwrap();

        assert!(store.get_long_term_card(&k_main).unwrap().is_none());

        let saved = store
            .upsert_long_term_card(&k_main, "payments", Some("支付"), Some("支付网关"), 2_000)
            .unwrap();
        assert_eq!(saved.full_name, "payments");
        assert_eq!(saved.short.as_deref(), Some("支付"));
        assert_eq!(saved.role.as_deref(), Some("支付网关"));
        assert_eq!(saved.created_at, 2_000);
        assert_eq!(saved.updated_at, 2_000);

        // Overwrite same key preserves created_at and updates fields + updated_at.
        let updated = store
            .upsert_long_term_card(&k_main, "billing", Some("账单"), Some("账单核心"), 5_000)
            .unwrap();
        assert_eq!(updated.full_name, "billing");
        assert_eq!(updated.short.as_deref(), Some("账单"));
        assert_eq!(updated.role.as_deref(), Some("账单核心"));
        assert_eq!(updated.created_at, 2_000);
        assert_eq!(updated.updated_at, 5_000);

        // Separate worktree and separate CLI stay completely independent.
        store
            .upsert_long_term_card(&k_wt, "payments-wt", Some("分支"), Some("特性分支"), 6_000)
            .unwrap();
        store
            .upsert_long_term_card(&k_codex, "payments-cx", Some("代码"), Some("实现"), 7_000)
            .unwrap();
        assert_eq!(store.list_long_term_cards().unwrap().len(), 3);

        // Retention cleanup far in the future MUST NEVER expire long_term_cards.
        store.run_cleanup(9_999_999_999_999).unwrap();
        assert_eq!(store.list_long_term_cards().unwrap().len(), 3);
        assert_eq!(
            store
                .get_long_term_card(&k_main)
                .unwrap()
                .unwrap()
                .full_name,
            "billing"
        );

        // Forget is exact to key and idempotent.
        assert!(store.delete_long_term_card(&k_main).unwrap());
        assert!(!store.delete_long_term_card(&k_main).unwrap());
        assert!(store.get_long_term_card(&k_main).unwrap().is_none());
        assert!(store.get_long_term_card(&k_wt).unwrap().is_some());
        assert!(store.get_long_term_card(&k_codex).unwrap().is_some());
    }

    #[test]
    fn sub_agent_isolation_blocks_long_term_card_mutations_in_store() {
        let tmp = TempDir::new().unwrap();
        let mut store = Store::open(tmp.path(), 1_000).unwrap();

        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "dev", "/tmp/h.sock", "gen1", 1_000, || {
                [0x01; 16]
            })
            .unwrap();
        let parent_inc = Incarnation {
            kind: "host_session".into(),
            value: "sess-parent".into(),
            source: "herdr:claude".into(),
        };
        let (parent, st_p) = store
            .reconcile_instance_with_status(
                &sess.session_id,
                "w1:p1",
                "claude",
                &parent_inc,
                Some("lead"),
                1_000,
                || [0x02; 16],
            )
            .unwrap();
        assert_eq!(st_p, InstanceReconcileStatus::Created);
        assert!(
            !store
                .is_sub_agent_instance(&parent.instance_id, &sess.session_id, "w1:p1")
                .unwrap()
        );

        let spawn_op = "op_11111111111111111111111111111111";
        store
            .reserve_operation(spawn_op, &parent.instance_id, "spawn", b"{}", 1_100)
            .unwrap();
        let child_inc = Incarnation {
            kind: "host_session".into(),
            value: "sess-child".into(),
            source: "herdr:codex".into(),
        };
        let (child, _) = store
            .commit_spawn_child(
                &parent.instance_id,
                &sess.session_id,
                "w1:p2",
                "codex",
                &child_inc,
                Some("lead-codex"),
                spawn_op,
                Some("tab-2"),
                1_200,
                || [0x03; 16],
                |_| "{}".into(),
            )
            .unwrap();
        assert!(
            store
                .is_sub_agent_instance(&child.instance_id, &sess.session_id, "w1:p2")
                .unwrap()
        );

        let key = LongTermCardKey::from_parts("/repo", "/repo", "codex").unwrap();
        let card_op = "op_22222222222222222222222222222222";
        store
            .reserve_operation(card_op, &child.instance_id, "card", b"{}", 1_300)
            .unwrap();

        let err = store
            .complete_card_update_with_long_term(
                card_op,
                &child.instance_id,
                &sess.session_id,
                "w1:p2",
                Some("lead-codex"),
                Some(LongTermCardMutation::Upsert {
                    key: &key,
                    full_name: "lead-codex",
                    short: Some("子"),
                    role: Some("worker"),
                }),
                1_300,
                |_| Ok("{}".into()),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotAuthorized);
        assert!(store.get_long_term_card(&key).unwrap().is_none());

        // Main Agent saves long-term card, then sub-agent tries to forget it -> NotAuthorized and card intact.
        store
            .upsert_long_term_card(&key, "main-codex", Some("主"), Some("owner"), 1_400)
            .unwrap();
        let err_forget = store
            .complete_card_update_with_long_term(
                card_op,
                &child.instance_id,
                &sess.session_id,
                "w1:p2",
                Some("lead-codex"),
                Some(LongTermCardMutation::Forget { key: &key }),
                1_500,
                |_| Ok("{}".into()),
            )
            .unwrap_err();
        assert_eq!(err_forget.code, ErrorCode::NotAuthorized);
        assert_eq!(
            store.get_long_term_card(&key).unwrap().unwrap().full_name,
            "main-codex"
        );

        // Verify `has_completed_card_operation` works on pending vs completed card ops and respects exclude_op_id.
        assert!(
            !store
                .has_completed_card_operation(&parent.instance_id, None)
                .unwrap()
        );
        let parent_card_op = "op_33333333333333333333333333333333";
        store
            .reserve_operation(parent_card_op, &parent.instance_id, "card", b"{}", 1_600)
            .unwrap();
        assert!(
            !store
                .has_completed_card_operation(&parent.instance_id, None)
                .unwrap()
        );
        store
            .complete_card_update_with_long_term(
                parent_card_op,
                &parent.instance_id,
                &sess.session_id,
                "w1:p1",
                Some("lead"),
                None,
                1_600,
                |_| Ok("{}".into()),
            )
            .unwrap();
        assert!(
            store
                .has_completed_card_operation(&parent.instance_id, None)
                .unwrap()
        );
        assert!(
            !store
                .has_completed_card_operation(&parent.instance_id, Some(parent_card_op))
                .unwrap()
        );
    }

    #[test]
    fn reconcile_instance_with_status_distinguishes_created_existing_and_replaced() {
        let tmp = TempDir::new().unwrap();
        let mut store = Store::open(tmp.path(), 1_000).unwrap();
        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "dev", "/tmp/h.sock", "gen1", 1_000, || {
                [0x10; 16]
            })
            .unwrap();
        let inc1 = Incarnation {
            kind: "host_session".into(),
            value: "sess-1".into(),
            source: "herdr:claude".into(),
        };
        let (r1, s1) = store
            .reconcile_instance_with_status(
                &sess.session_id,
                "w1:p1",
                "claude",
                &inc1,
                Some("web"),
                1_000,
                || [0x11; 16],
            )
            .unwrap();
        assert_eq!(s1, InstanceReconcileStatus::Created);

        let (r2, s2) = store
            .reconcile_instance_with_status(
                &sess.session_id,
                "w1:p1",
                "claude",
                &inc1,
                Some("web-v2"),
                2_000,
                || [0x12; 16],
            )
            .unwrap();
        assert_eq!(s2, InstanceReconcileStatus::Existing);
        assert_eq!(r2.instance_id, r1.instance_id);

        let inc2 = Incarnation {
            kind: "host_session".into(),
            value: "sess-2".into(),
            source: "herdr:claude".into(),
        };
        let (r3, s3) = store
            .reconcile_instance_with_status(
                &sess.session_id,
                "w1:p1",
                "claude",
                &inc2,
                Some("web-v2"),
                3_000,
                || [0x13; 16],
            )
            .unwrap();
        assert_eq!(
            s3,
            InstanceReconcileStatus::Replaced {
                previous_instance_id: r1.instance_id.clone()
            }
        );
        assert_ne!(r3.instance_id, r1.instance_id);
    }
}
