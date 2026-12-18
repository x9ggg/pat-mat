-- pat-mat SQLite schema v6 (Phase 3 FIX-10 / SPEC-7: generation-scoped durable notification
-- jobs, input-protection deferral, crash recovery, and independent FIX-05 x FIX-10 pre-reinstall
-- notification cutoff).
-- Applied transactionally by patmat-store with PRAGMA user_version = 6.
-- Forward-only: preserves the legacy `notifications` table as a compatibility projection for
-- `ask`-backed kinds and never modifies `0001`..`0005` tables or data.
-- Zero-persistence boundary: NEVER stores raw or redacted terminal screen text, drafts,
-- dialog-answer inputs, or credentials. Original reply/auto-result bodies remain in existing
-- `replies` / `task_results_meta` / `result_revisions` tables; `payload_json` holds ONLY
-- allowlisted non-sensitive structured metadata (e.g. for `target_closed` reconstruction).

CREATE TABLE IF NOT EXISTS notification_jobs (
  seq                INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id            TEXT NOT NULL CHECK (length(task_id) > 0),
  task_kind          TEXT NOT NULL DEFAULT 'ask' CHECK (task_kind IN ('ask', 'tell')),
  notification_kind  TEXT NOT NULL CHECK (
    notification_kind IN ('success', 'refusal', 'failure', 'correction', 'target_closed')
  ),
  revision_seq       INTEGER NOT NULL DEFAULT 0 CHECK (revision_seq >= 0),
  target_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  state              TEXT NOT NULL DEFAULT 'pending' CHECK (
    state IN ('pending', 'claimed', 'delivered', 'failed', 'skipped', 'unknown')
  ),
  created_at         INTEGER NOT NULL,
  claimed_at         INTEGER NULL,
  finished_at        INTEGER NULL,
  error_code         TEXT NULL,
  close_reason       TEXT NULL,
  payload_json       TEXT NULL,
  -- Exact-generation uniqueness; SQLite's unique index also accelerates exact-generation CAS on
  -- `(task_id, notification_kind, revision_seq)`. Note: NO foreign key on `task_id -> asks(id)`
  -- because `tell` `target_closed` notifications carry `tell` notice/queue IDs, not `asks` rows.
  UNIQUE (task_id, notification_kind, revision_seq),
  CHECK (
    (state = 'pending' AND claimed_at IS NULL AND finished_at IS NULL)
    OR (state = 'claimed' AND claimed_at IS NOT NULL AND finished_at IS NULL)
    OR (state IN ('delivered', 'unknown') AND claimed_at IS NOT NULL AND finished_at IS NOT NULL)
    OR (state IN ('failed', 'skipped') AND finished_at IS NOT NULL)
  )
);

-- Per-state / per-target pending poll and startup crash recovery (`state = 'claimed'`).
CREATE INDEX IF NOT EXISTS notification_jobs_state_target_seq
  ON notification_jobs(state, target_instance_id, seq);

-- Per-target instance lookup and FK scan during `instances` retention cleanup.
CREATE INDEX IF NOT EXISTS notification_jobs_target_seq
  ON notification_jobs(target_instance_id, seq);

-- Per-task chronological history and latest-generation projection sync (`ORDER BY seq DESC`).
CREATE INDEX IF NOT EXISTS notification_jobs_task_seq
  ON notification_jobs(task_id, seq);

-- Retention pruning of terminal rows by `finished_at` and stale pending rows by `created_at`.
CREATE INDEX IF NOT EXISTS notification_jobs_retention_finished
  ON notification_jobs(finished_at)
  WHERE finished_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS notification_jobs_retention_created
  ON notification_jobs(state, created_at);
