-- pat-mat SQLite schema v7 (Phase 3 post-review fixes: P6 distinct auto_result refusal &
-- non-manual auto_failed / clarification turn outcomes; P10 exact pending tell raw body storage).
-- Applied transactionally by patmat-store with PRAGMA user_version = 7.
-- Forward-only: never modifies 0001..0006 migration SQL or existing data.
-- Zero-persistence boundary: `pending_raw_body` stores ONLY the normalized pending `tell` message
-- body (identical retention scope to `rendered_envelope`) and is cleared to NULL on terminal state.

-- 1. Rebuild `task_results_meta` to include `'refused'` in `auto_result_kind`.
CREATE TABLE task_results_meta_v7 (
    ask_id                     TEXT PRIMARY KEY REFERENCES asks(id),
    task_kind                  TEXT NOT NULL CHECK (task_kind IN (
        'peer_ask', 'parent_spawn_prompt', 'parent_child_ask', 'management_ask', 'management_send'
    )),
    result_mode                TEXT NOT NULL CHECK (result_mode IN ('explicit_reply', 'auto_result')),
    parent_instance_id         TEXT,
    target_cwd                 TEXT,
    target_kind                TEXT,
    target_name                TEXT,
    codex_session_id           TEXT,
    input_marker               TEXT,
    transcript_path            TEXT,
    transcript_baseline_offset INTEGER,
    result_source              TEXT NOT NULL DEFAULT 'none' CHECK (result_source IN (
        'none', 'auto_transcript', 'explicit_reply', 'explicit_reply_corrected'
    )),
    result_availability        TEXT NOT NULL DEFAULT 'pending' CHECK (result_availability IN (
        'pending', 'available', 'clarification', 'no_output', 'unmatched',
        'failed', 'refused', 'interrupted', 'exited', 'abandoned'
    )),
    auto_result_kind           TEXT CHECK (auto_result_kind IS NULL OR auto_result_kind IN (
        'final_answer', 'clarification', 'no_output', 'failed', 'refused', 'interrupted'
    )),
    auto_result_body           TEXT,
    auto_result_evidence_json  TEXT,
    auto_result_saved_at       INTEGER,
    discrepancy_detected       INTEGER NOT NULL DEFAULT 0 CHECK (discrepancy_detected IN (0, 1)),
    discrepancy_notified_at    INTEGER,
    completed_at               INTEGER,
    initiator_pulled_at        INTEGER,
    notification_suppressed_at INTEGER,
    updated_at                 INTEGER NOT NULL
);

INSERT INTO task_results_meta_v7 (
    ask_id,
    task_kind,
    result_mode,
    parent_instance_id,
    target_cwd,
    target_kind,
    target_name,
    codex_session_id,
    input_marker,
    transcript_path,
    transcript_baseline_offset,
    result_source,
    result_availability,
    auto_result_kind,
    auto_result_body,
    auto_result_evidence_json,
    auto_result_saved_at,
    discrepancy_detected,
    discrepancy_notified_at,
    completed_at,
    initiator_pulled_at,
    notification_suppressed_at,
    updated_at
)
SELECT
    ask_id,
    task_kind,
    result_mode,
    parent_instance_id,
    target_cwd,
    target_kind,
    target_name,
    codex_session_id,
    input_marker,
    transcript_path,
    transcript_baseline_offset,
    result_source,
    result_availability,
    auto_result_kind,
    auto_result_body,
    auto_result_evidence_json,
    auto_result_saved_at,
    discrepancy_detected,
    discrepancy_notified_at,
    completed_at,
    initiator_pulled_at,
    notification_suppressed_at,
    updated_at
FROM task_results_meta;

DROP TABLE task_results_meta;
ALTER TABLE task_results_meta_v7 RENAME TO task_results_meta;

CREATE INDEX IF NOT EXISTS idx_task_results_meta_mode_source
    ON task_results_meta(result_mode, result_source, completed_at);

CREATE INDEX IF NOT EXISTS idx_task_results_meta_parent
    ON task_results_meta(parent_instance_id);

CREATE INDEX IF NOT EXISTS idx_task_results_meta_cwd
    ON task_results_meta(target_cwd);

-- 2. Rebuild `managed_turns` to include `'clarification'` and `'auto_failed'` in `terminal_outcome`,
--    strictly separating automatic turn failure / clarification from manual `abandoned` / `answered`.
CREATE TABLE managed_turns_v7 (
  ask_id TEXT PRIMARY KEY REFERENCES asks(id),
  child_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  parent_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  turn INTEGER NOT NULL CHECK (turn >= 1),
  state TEXT NOT NULL CHECK (state IN ('active', 'awaiting_reply', 'stopping', 'closed')),
  terminal_outcome TEXT NULL CHECK (
    terminal_outcome IS NULL
    OR terminal_outcome IN (
      'answered',
      'refused',
      'clarification',
      'auto_failed',
      'interrupted',
      'exited',
      'abandoned'
    )
  ),
  started_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  closed_at INTEGER NULL,
  UNIQUE (child_instance_id, turn),
  CHECK (
    (state = 'closed' AND terminal_outcome IS NOT NULL AND closed_at IS NOT NULL)
    OR (state != 'closed' AND terminal_outcome IS NULL AND closed_at IS NULL)
  )
);

INSERT INTO managed_turns_v7 (
  ask_id,
  child_instance_id,
  parent_instance_id,
  turn,
  state,
  terminal_outcome,
  started_at,
  updated_at,
  closed_at
)
SELECT
  ask_id,
  child_instance_id,
  parent_instance_id,
  turn,
  state,
  terminal_outcome,
  started_at,
  updated_at,
  closed_at
FROM managed_turns;

DROP TABLE managed_turns;
ALTER TABLE managed_turns_v7 RENAME TO managed_turns;

CREATE UNIQUE INDEX one_open_managed_turn
ON managed_turns(child_instance_id)
WHERE state != 'closed';

CREATE INDEX managed_turns_parent ON managed_turns(parent_instance_id, started_at);

-- 3. Optional normalized raw body for pending `tell` items so re-send / replace preview restores
--    the exact original message without lossy envelope unescaping. Cleared to NULL on terminal state.
ALTER TABLE delivery_queue ADD COLUMN pending_raw_body TEXT;
