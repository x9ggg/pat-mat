-- Phase 3 Issue #39: per-target durable delivery queue and per-target pause/reachability state.
-- Applied transactionally by patmat-store with PRAGMA user_version = 3.
-- Forward-only: never modifies 0001_initial.sql or 0002_phase2.sql tables or data.
-- Zero-persistence boundary: NEVER stores raw or redacted terminal screen text, drafts, or
-- interactive dialog inputs.

CREATE TABLE delivery_queue (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id TEXT NOT NULL UNIQUE,
  operation_id TEXT NOT NULL UNIQUE REFERENCES operations(operation_id),
  message_kind TEXT NOT NULL CHECK (
    message_kind IN ('ask', 'tell', 'send_message', 'reply_notification')
  ),
  origin_class TEXT NOT NULL CHECK (
    origin_class IN ('peer', 'parent', 'management', 'system')
  ),
  from_type TEXT NOT NULL CHECK (from_type IN ('agent', 'management', 'system')),
  from_id TEXT NOT NULL,
  auth_scope TEXT NOT NULL,
  auth_connection_id TEXT NULL,
  auth_conversation_id TEXT NULL,
  target_host TEXT NOT NULL CHECK (target_host IN ('herdr', 'hc')),
  target_session_id TEXT NOT NULL REFERENCES workspace_sessions(session_id),
  target_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  target_pane_id TEXT NOT NULL,
  target_address TEXT NOT NULL,
  target_display TEXT NOT NULL,
  input_marker TEXT NOT NULL,
  rendered_envelope TEXT NOT NULL,
  subject TEXT NULL,
  state TEXT NOT NULL CHECK (
    state IN (
      'queued',
      'sending',
      'delivered',
      'failed',
      'delivery_unknown',
      'cancelled',
      'replaced',
      'ended_target_gone'
    )
  ),
  claim_state TEXT NOT NULL DEFAULT 'unclaimed' CHECK (
    claim_state IN ('unclaimed', 'claimed', 'confirmed_not_sent', 'uncertain_sent', 'sent')
  ),
  attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  defer_reason TEXT NULL,
  last_error_code TEXT NULL,
  last_error_message TEXT NULL,
  last_attempt_at INTEGER NULL,
  claimed_at INTEGER NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  finished_at INTEGER NULL
);

CREATE INDEX delivery_queue_target_fifo
ON delivery_queue(target_host, target_session_id, target_instance_id, state, seq);

CREATE INDEX delivery_queue_target_pending
ON delivery_queue(target_instance_id, seq)
WHERE state IN ('queued', 'sending');

CREATE INDEX delivery_queue_target_origin_pending
ON delivery_queue(target_instance_id, origin_class, seq)
WHERE state IN ('queued', 'sending');

CREATE INDEX delivery_queue_auth_scope
ON delivery_queue(auth_scope, state);

CREATE TABLE target_queue_states (
  target_instance_id TEXT PRIMARY KEY REFERENCES instances(instance_id),
  target_host TEXT NOT NULL CHECK (target_host IN ('herdr', 'hc')),
  target_session_id TEXT NOT NULL REFERENCES workspace_sessions(session_id),
  paused_reason TEXT NULL,
  paused_item_id TEXT NULL REFERENCES delivery_queue(message_id),
  paused_at INTEGER NULL,
  unreachable_reason TEXT NULL,
  last_attempt_at INTEGER NULL,
  last_error_code TEXT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX target_queue_states_paused
ON target_queue_states(target_host, target_session_id)
WHERE paused_reason IS NOT NULL;
