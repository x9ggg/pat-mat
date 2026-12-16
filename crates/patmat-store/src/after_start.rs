//! Persisted `after_start_states` operations for spawned sub-agents (Phase 2 Issue #24).
//!
//! Tracks both `post_start_once` and `first_prompt_prefix` actions through
//! `pending -> sending -> confirmed | failed | unknown` with atomic claim transitions so daemon
//! restarts and concurrent calls never duplicate execution.

use patmat_core::config::AfterStartMode;
use patmat_core::error::{ErrorCode, PatmatError};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::{Store, store_err};

/// Durable lifecycle state for a spawned child's `after_start` action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AfterStartState {
    Pending,
    Sending,
    Confirmed,
    Failed,
    Unknown,
}

impl AfterStartState {
    pub fn as_str(self) -> &'static str {
        match self {
            AfterStartState::Pending => "pending",
            AfterStartState::Sending => "sending",
            AfterStartState::Confirmed => "confirmed",
            AfterStartState::Failed => "failed",
            AfterStartState::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(AfterStartState::Pending),
            "sending" => Some(AfterStartState::Sending),
            "confirmed" => Some(AfterStartState::Confirmed),
            "failed" => Some(AfterStartState::Failed),
            "unknown" => Some(AfterStartState::Unknown),
            _ => None,
        }
    }
}

/// Seed row passed to [`Store::commit_spawn_child_with_after_start`] to persist `after_start`
/// intent atomically in the same transaction as the child instance and `spawn_relations` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAfterStartSeed {
    pub mode: AfterStartMode,
    pub payload: String,
}

/// One persisted row from `after_start_states`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AfterStartRecord {
    pub child_instance_id: String,
    pub operation_id: String,
    pub mode: AfterStartMode,
    pub payload: String,
    pub state: AfterStartState,
    pub error_code: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub(crate) fn insert_after_start_in_tx(
    tx: &Transaction<'_>,
    child_instance_id: &str,
    operation_id: &str,
    mode: AfterStartMode,
    payload: &str,
    now_ms: i64,
) -> Result<(), PatmatError> {
    tx.execute(
        "INSERT INTO after_start_states (
            child_instance_id, operation_id, mode, payload, state, error_code, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, 'pending', NULL, ?5, ?5)",
        params![child_instance_id, operation_id, mode.as_str(), payload, now_ms],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("insert after_start_state ({}): {e}", mode.as_str()),
        )
    })?;
    Ok(())
}

impl Store {
    /// Insert a new `pending` `after_start_states` row for a spawned child.
    pub fn insert_after_start_state(
        &mut self,
        child_instance_id: &str,
        operation_id: &str,
        mode: AfterStartMode,
        payload: &str,
        now_ms: i64,
    ) -> Result<AfterStartRecord, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("insert_after_start_state tx: {e}"),
                )
            })?;
        insert_after_start_in_tx(&tx, child_instance_id, operation_id, mode, payload, now_ms)?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("insert_after_start_state commit: {e}"),
            )
        })?;
        Ok(AfterStartRecord {
            child_instance_id: child_instance_id.to_string(),
            operation_id: operation_id.to_string(),
            mode,
            payload: payload.to_string(),
            state: AfterStartState::Pending,
            error_code: None,
            created_at: now_ms,
            updated_at: now_ms,
        })
    }

    /// Look up one `after_start_states` row for `(child_instance_id, mode)`.
    pub fn get_after_start_state(
        &self,
        child_instance_id: &str,
        mode: AfterStartMode,
    ) -> Result<Option<AfterStartRecord>, PatmatError> {
        self.conn
            .query_row(
                "SELECT child_instance_id, operation_id, mode, payload, state, error_code, created_at, updated_at
                 FROM after_start_states
                 WHERE child_instance_id = ?1 AND mode = ?2",
                params![child_instance_id, mode.as_str()],
                decode_after_start_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select after_start_state: {e}"),
                )
            })
    }

    /// Return the pending `first_prompt_prefix` record for `child_instance_id`, if any.
    ///
    /// Returns `None` once the prefix has transitioned out of `pending` (`sending`, `confirmed`,
    /// `failed`, or `unknown`), preventing duplicate application across turns or restarts.
    pub fn get_pending_first_prompt_prefix(
        &self,
        child_instance_id: &str,
    ) -> Result<Option<AfterStartRecord>, PatmatError> {
        self.conn
            .query_row(
                "SELECT child_instance_id, operation_id, mode, payload, state, error_code, created_at, updated_at
                 FROM after_start_states
                 WHERE child_instance_id = ?1
                   AND mode = 'first_prompt_prefix'
                   AND state = 'pending'",
                params![child_instance_id],
                decode_after_start_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select pending first_prompt_prefix: {e}"),
                )
            })
    }

    /// Atomically claim a `pending` `after_start` row by transitioning it to `sending`.
    ///
    /// Returns `Ok(true)` iff this caller won the claim (`pending -> sending`); returns `Ok(false)`
    /// if the row does not exist or is already in `sending`/`confirmed`/`failed`/`unknown`.
    pub fn claim_after_start_sending(
        &mut self,
        child_instance_id: &str,
        mode: AfterStartMode,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("claim_after_start_sending tx: {e}"),
                )
            })?;
        let changed = tx
            .execute(
                "UPDATE after_start_states
                 SET state = 'sending', updated_at = ?1
                 WHERE child_instance_id = ?2
                   AND mode = ?3
                   AND state = 'pending'",
                params![now_ms, child_instance_id, mode.as_str()],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("claim after_start_state sending: {e}"),
                )
            })?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("claim_after_start_sending commit: {e}"),
            )
        })?;
        Ok(changed == 1)
    }

    /// Record the terminal outcome (`confirmed`, `failed`, or `unknown`) of an `after_start` row.
    ///
    /// - From `sending`: transitions to `confirmed`, `failed`, or `unknown`.
    /// - From `pending`: permits marking `failed` when a pre-send safety gate (e.g. blocked prompt
    ///   or non-empty input box) prevented dispatch without ever entering `sending`.
    pub fn finish_after_start_state(
        &mut self,
        child_instance_id: &str,
        mode: AfterStartMode,
        final_state: AfterStartState,
        error_code: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        if !matches!(
            final_state,
            AfterStartState::Confirmed | AfterStartState::Failed | AfterStartState::Unknown
        ) {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "after_start terminal state must be confirmed, failed, or unknown (got {})",
                    final_state.as_str()
                ),
            )
            .with_stage("store"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finish_after_start_state tx: {e}"),
                )
            })?;
        let changed = if final_state == AfterStartState::Failed {
            tx.execute(
                "UPDATE after_start_states
                 SET state = ?1, error_code = ?2, updated_at = ?3
                 WHERE child_instance_id = ?4
                   AND mode = ?5
                   AND state IN ('pending', 'sending')",
                params![
                    final_state.as_str(),
                    error_code,
                    now_ms,
                    child_instance_id,
                    mode.as_str()
                ],
            )
        } else {
            tx.execute(
                "UPDATE after_start_states
                 SET state = ?1, error_code = ?2, updated_at = ?3
                 WHERE child_instance_id = ?4
                   AND mode = ?5
                   AND state = 'sending'",
                params![
                    final_state.as_str(),
                    error_code,
                    now_ms,
                    child_instance_id,
                    mode.as_str()
                ],
            )
        }
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("finish after_start_state: {e}"),
            )
        })?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("finish_after_start_state commit: {e}"),
            )
        })?;
        Ok(changed == 1)
    }

    /// Reset a claimed `sending` `first_prompt_prefix` row back to `pending` when Turn-1 delivery
    /// definitely failed BEFORE reaching the child (`DeliveryState::Failed` or envelope rendering
    /// error), preserving `error_code` as the latest diagnostic so an explicit retry (`patmat ask`)
    /// still attaches the preset prefix / degraded sub-agent context ONCE.
    ///
    /// NEVER call on `DeliveryState::Unknown` (which must transition to terminal
    /// `AfterStartState::Unknown` and never re-send).
    pub fn reset_first_prompt_prefix_to_pending(
        &mut self,
        child_instance_id: &str,
        error_code: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("reset_first_prompt_prefix_to_pending tx: {e}"),
                )
            })?;
        let changed = tx
            .execute(
                "UPDATE after_start_states
                 SET state = 'pending', error_code = ?1, updated_at = ?2
                 WHERE child_instance_id = ?3
                   AND mode = 'first_prompt_prefix'
                   AND state = 'sending'",
                params![error_code, now_ms, child_instance_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("reset first_prompt_prefix to pending: {e}"),
                )
            })?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("reset_first_prompt_prefix_to_pending commit: {e}"),
            )
        })?;
        Ok(changed == 1)
    }
}

fn decode_after_start_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AfterStartRecord> {
    let mode_str: String = row.get(2)?;
    let state_str: String = row.get(4)?;
    let mode = AfterStartMode::parse(&mode_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Text,
            format!("invalid after_start mode: {mode_str}").into(),
        )
    })?;
    let state = AfterStartState::parse(&state_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            format!("invalid after_start state: {state_str}").into(),
        )
    })?;
    Ok(AfterStartRecord {
        child_instance_id: row.get(0)?,
        operation_id: row.get(1)?,
        mode,
        payload: row.get(3)?,
        state,
        error_code: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}
