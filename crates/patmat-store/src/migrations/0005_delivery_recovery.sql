-- pat-mat SQLite schema v5 (Phase 3 Issue #42: durable queue recovery, batch traceability,
-- automatic unknown-delivery verification, and separate human resolution / linked redispatch).
-- Applied transactionally by patmat-store with PRAGMA user_version = 5.

ALTER TABLE delivery_queue ADD COLUMN batch_id TEXT;
ALTER TABLE delivery_queue ADD COLUMN batch_marker TEXT;
ALTER TABLE delivery_queue ADD COLUMN batch_size INTEGER;
ALTER TABLE delivery_queue ADD COLUMN batch_index INTEGER;
ALTER TABLE delivery_queue ADD COLUMN pre_send_seq INTEGER;
ALTER TABLE delivery_queue ADD COLUMN pre_send_turn INTEGER;
ALTER TABLE delivery_queue ADD COLUMN pre_send_codex_session_id TEXT;
ALTER TABLE delivery_queue ADD COLUMN pre_send_transcript_path TEXT;
ALTER TABLE delivery_queue ADD COLUMN pre_send_transcript_offset INTEGER;
ALTER TABLE delivery_queue ADD COLUMN priority_seq INTEGER;
ALTER TABLE delivery_queue ADD COLUMN retry_of_message_id TEXT;

CREATE INDEX IF NOT EXISTS delivery_queue_target_priority_fifo
  ON delivery_queue(target_instance_id, COALESCE(priority_seq, seq), seq)
  WHERE state IN ('queued', 'sending');

CREATE INDEX IF NOT EXISTS delivery_queue_retry_of_idx
  ON delivery_queue(retry_of_message_id)
  WHERE retry_of_message_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS delivery_queue_batch_idx
  ON delivery_queue(batch_id)
  WHERE batch_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS delivery_resolutions (
  message_id TEXT PRIMARY KEY REFERENCES delivery_queue(message_id),
  target_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  original_host_code TEXT,
  original_evidence_json TEXT,
  auto_check_verdict TEXT NOT NULL DEFAULT 'pending' CHECK (auto_check_verdict IN (
    'pending',
    'confirmed_received',
    'inconclusive',
    'target_unreachable',
    'target_gone'
  )),
  auto_check_evidence_json TEXT,
  auto_checked_at INTEGER,
  resolution_state TEXT NOT NULL DEFAULT 'pending' CHECK (resolution_state IN (
    'pending',
    'auto_confirmed_received',
    'human_confirm_received',
    'human_abandoned',
    'human_redispatched'
  )),
  resolution_source TEXT CHECK (resolution_source IS NULL OR resolution_source IN (
    'auto_verified',
    'late_evidence',
    'human_management'
  )),
  human_decision TEXT CHECK (human_decision IS NULL OR human_decision IN (
    'confirm_received',
    'abandon',
    'redispatch'
  )),
  decided_by TEXT,
  decided_at INTEGER,
  decision_operation_id TEXT,
  user_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (user_confirmed IN (0, 1)),
  not_received_verified INTEGER NOT NULL DEFAULT 0 CHECK (not_received_verified IN (0, 1)),
  decision_note TEXT,
  redispatched_message_id TEXT,
  redispatched_operation_id TEXT,
  actual_outcome TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS delivery_resolutions_target_pending_idx
  ON delivery_resolutions(target_instance_id, resolution_state, created_at);

CREATE INDEX IF NOT EXISTS delivery_resolutions_redispatched_idx
  ON delivery_resolutions(redispatched_message_id)
  WHERE redispatched_message_id IS NOT NULL;
