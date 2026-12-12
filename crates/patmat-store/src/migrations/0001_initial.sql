-- Initial pat-mat Phase 1 collaboration schema (rulings Q8, Q9, Q10).
-- Applied transactionally by patmat-store with PRAGMA user_version = 1.

CREATE TABLE workspace_sessions (
  session_id TEXT PRIMARY KEY,
  host TEXT NOT NULL CHECK (host IN ('herdr', 'hc')),
  session_name TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  host_generation TEXT NOT NULL,
  last_seen_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX workspace_sessions_live_gen
ON workspace_sessions(host, endpoint, host_generation);

CREATE TABLE instances (
  instance_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES workspace_sessions(session_id),
  pane_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  incarnation_kind TEXT NOT NULL,
  incarnation_value TEXT NOT NULL,
  current_name TEXT NULL,
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  ended_at INTEGER NULL
);

CREATE UNIQUE INDEX one_live_instance
ON instances(session_id, pane_id)
WHERE ended_at IS NULL;

CREATE TABLE operations (
  operation_id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  method TEXT NOT NULL,
  args_sha256 TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending', 'completed', 'failed', 'unknown')),
  request_id TEXT NULL,
  outcome_json TEXT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX operations_principal ON operations(principal_id, created_at);

CREATE TABLE asks (
  id TEXT PRIMARY KEY,
  operation_id TEXT NOT NULL UNIQUE REFERENCES operations(operation_id),
  from_type TEXT NOT NULL CHECK (from_type IN ('agent', 'management')),
  from_id TEXT NOT NULL,
  from_connection_id TEXT NULL,
  from_conversation_id TEXT NULL,
  from_address TEXT NOT NULL,
  from_session_id TEXT NULL REFERENCES workspace_sessions(session_id),
  from_pane_id TEXT NULL,
  to_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  to_session_id TEXT NOT NULL REFERENCES workspace_sessions(session_id),
  to_pane_id TEXT NOT NULL,
  to_address TEXT NOT NULL,
  subject TEXT NOT NULL,
  subject_source TEXT NOT NULL CHECK (subject_source IN ('explicit', 'summary')),
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  execution TEXT NOT NULL CHECK (execution IN ('unknown', 'started', 'blocked', 'turn_ended')),
  execution_evidence_json TEXT NULL,
  acceptance TEXT NOT NULL CHECK (acceptance IN ('unverified', 'accepted', 'rejected'))
);

CREATE INDEX asks_sender ON asks(from_id, created_at);
CREATE INDEX asks_recipient ON asks(to_instance_id, created_at);
CREATE INDEX asks_expiry ON asks(expires_at);

CREATE TABLE deliveries (
  message_id TEXT PRIMARY KEY,
  operation_id TEXT NOT NULL UNIQUE REFERENCES operations(operation_id),
  message_kind TEXT NOT NULL CHECK (message_kind IN ('ask', 'tell')),
  target_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  state TEXT NOT NULL CHECK (state IN ('queued', 'sending', 'delivered', 'failed', 'unknown')),
  host_code TEXT NULL,
  evidence_json TEXT NULL,
  started_at INTEGER NULL,
  finished_at INTEGER NULL
);

CREATE TABLE replies (
  ask_id TEXT PRIMARY KEY REFERENCES asks(id),
  operation_id TEXT NOT NULL UNIQUE REFERENCES operations(operation_id),
  by_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  by_address TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('answer', 'refusal')),
  body TEXT NOT NULL,
  saved_at INTEGER NOT NULL
);

CREATE TABLE notifications (
  ask_id TEXT PRIMARY KEY REFERENCES replies(ask_id),
  target_instance_id TEXT NULL REFERENCES instances(instance_id),
  state TEXT NOT NULL CHECK (state IN ('pending', 'claimed', 'delivered', 'failed', 'unknown', 'skipped')),
  claimed_at INTEGER NULL,
  finished_at INTEGER NULL,
  error_code TEXT NULL
);

CREATE TABLE notices (
  id TEXT PRIMARY KEY,
  operation_id TEXT NOT NULL UNIQUE REFERENCES operations(operation_id),
  from_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  to_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE spawn_relations (
  child_instance_id TEXT PRIMARY KEY REFERENCES instances(instance_id),
  parent_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  session_id TEXT NOT NULL REFERENCES workspace_sessions(session_id),
  operation_id TEXT NOT NULL UNIQUE REFERENCES operations(operation_id),
  created_tab_id TEXT NULL,
  created_at INTEGER NOT NULL,
  ended_at INTEGER NULL
);

CREATE INDEX children_parent ON spawn_relations(parent_instance_id);

CREATE TABLE management_clients (
  client_id TEXT PRIMARY KEY,
  client_type TEXT NOT NULL,
  display_name TEXT NOT NULL,
  origin_requirement TEXT NOT NULL,
  credential_hash BLOB NOT NULL,
  paired_at INTEGER NOT NULL,
  revoked_at INTEGER NULL,
  last_used_at INTEGER NULL
);

CREATE TABLE management_connections (
  connection_id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES management_clients(client_id),
  conversation_id TEXT NULL,
  connected_at INTEGER NOT NULL,
  disconnected_at INTEGER NULL
);

CREATE TABLE expired_tombstones (
  id TEXT PRIMARY KEY,
  expired_at INTEGER NOT NULL
);

CREATE INDEX expired_tombstones_at ON expired_tombstones(expired_at);
