-- Phase 3 Issue #43: Shared sub-agent turns, Codex auto-results, reconciliation trail,
-- original-initiator success-notification suppression, and cross-entry task history.
-- Forward-only schema version 4 (ADR 0007).
--
-- Relax `notifications.ask_id` FK from `replies(ask_id)` to `asks(id)` so automatic Codex results
-- can record and deliver at-most-once initiator notifications BEFORE (or without) an explicit
-- `replies` row, while preserving all existing notification rows and FK safety.
CREATE TABLE notifications_v4 (
    ask_id             TEXT PRIMARY KEY REFERENCES asks(id),
    target_instance_id TEXT NULL REFERENCES instances(instance_id),
    state              TEXT NOT NULL CHECK (state IN ('pending', 'claimed', 'delivered', 'failed', 'unknown', 'skipped')),
    claimed_at         INTEGER NULL,
    finished_at        INTEGER NULL,
    error_code         TEXT NULL
);

INSERT INTO notifications_v4 (ask_id, target_instance_id, state, claimed_at, finished_at, error_code)
SELECT ask_id, target_instance_id, state, claimed_at, finished_at, error_code
FROM notifications;

DROP TABLE notifications;
ALTER TABLE notifications_v4 RENAME TO notifications;

CREATE TABLE IF NOT EXISTS task_results_meta (
    ask_id                    TEXT PRIMARY KEY REFERENCES asks(id),
    task_kind                 TEXT NOT NULL CHECK (task_kind IN (
        'peer_ask', 'parent_spawn_prompt', 'parent_child_ask', 'management_ask', 'management_send'
    )),
    result_mode               TEXT NOT NULL CHECK (result_mode IN ('explicit_reply', 'auto_result')),
    parent_instance_id        TEXT,
    target_cwd                TEXT,
    target_kind               TEXT,
    target_name               TEXT,
    codex_session_id          TEXT,
    input_marker              TEXT,
    transcript_path           TEXT,
    transcript_baseline_offset INTEGER,
    result_source             TEXT NOT NULL DEFAULT 'none' CHECK (result_source IN (
        'none', 'auto_transcript', 'explicit_reply', 'explicit_reply_corrected'
    )),
    result_availability       TEXT NOT NULL DEFAULT 'pending' CHECK (result_availability IN (
        'pending', 'available', 'clarification', 'no_output', 'unmatched',
        'failed', 'refused', 'interrupted', 'exited', 'abandoned'
    )),
    auto_result_kind          TEXT CHECK (auto_result_kind IS NULL OR auto_result_kind IN (
        'final_answer', 'clarification', 'no_output', 'failed', 'interrupted'
    )),
    auto_result_body          TEXT,
    auto_result_evidence_json TEXT,
    auto_result_saved_at      INTEGER,
    discrepancy_detected      INTEGER NOT NULL DEFAULT 0 CHECK (discrepancy_detected IN (0, 1)),
    discrepancy_notified_at   INTEGER,
    completed_at              INTEGER,
    initiator_pulled_at       INTEGER,
    notification_suppressed_at INTEGER,
    updated_at                INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_task_results_meta_mode_source
    ON task_results_meta(result_mode, result_source, completed_at);

CREATE INDEX IF NOT EXISTS idx_task_results_meta_parent
    ON task_results_meta(parent_instance_id);

CREATE INDEX IF NOT EXISTS idx_task_results_meta_cwd
    ON task_results_meta(target_cwd);

CREATE TABLE IF NOT EXISTS result_revisions (
    id                       INTEGER PRIMARY KEY AUTOINCREMENT,
    ask_id                   TEXT NOT NULL REFERENCES asks(id),
    revision_seq             INTEGER NOT NULL,
    source                   TEXT NOT NULL CHECK (source IN ('auto_transcript', 'explicit_reply')),
    kind                     TEXT NOT NULL,
    body                     TEXT,
    evidence_json            TEXT,
    discrepancy_against_prev INTEGER NOT NULL DEFAULT 0 CHECK (discrepancy_against_prev IN (0, 1)),
    created_at               INTEGER NOT NULL,
    UNIQUE (ask_id, revision_seq)
);

CREATE INDEX IF NOT EXISTS idx_result_revisions_ask
    ON result_revisions(ask_id, revision_seq);
