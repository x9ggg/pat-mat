-- Unified pat-mat Phase 2 schema migration (Issues #22, #24, #27, #28, #29, #31, #33; ADR 0006).
-- Applied transactionally by patmat-store with PRAGMA user_version = 2.
-- Forward-only: never modifies 0001_initial.sql tables or data.

-- 1. Long-term cards for Main Agents (#22).
--    Exempt from run_cleanup auto-expiration; NEVER stores doing, instance_id, or open requests.
CREATE TABLE long_term_cards (
  project_root TEXT NOT NULL,
  worktree_root TEXT NOT NULL,
  kind TEXT NOT NULL,
  full_name TEXT NOT NULL,
  short TEXT NULL,
  role TEXT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (project_root, worktree_root, kind)
);

-- 2. Persisted after_start execution state per spawned child (#24).
--    Startup recovery transitions sending -> unknown and pending -> failed to prevent duplicates.
CREATE TABLE after_start_states (
  child_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  operation_id TEXT NOT NULL REFERENCES operations(operation_id),
  mode TEXT NOT NULL CHECK (mode IN ('post_start_once', 'first_prompt_prefix')),
  payload TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending', 'sending', 'confirmed', 'failed', 'unknown')),
  error_code TEXT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (child_instance_id, mode)
);

CREATE INDEX after_start_states_operation ON after_start_states(operation_id);
CREATE INDEX after_start_states_state ON after_start_states(state);

-- 3. Sub-agent managed turns (#27 / #29; ADR 0006).
--    At most one open (state != 'closed') managed turn per child instance at any time.
CREATE TABLE managed_turns (
  ask_id TEXT PRIMARY KEY REFERENCES asks(id),
  child_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  parent_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  turn INTEGER NOT NULL CHECK (turn >= 1),
  state TEXT NOT NULL CHECK (state IN ('active', 'awaiting_reply', 'stopping', 'closed')),
  terminal_outcome TEXT NULL CHECK (
    terminal_outcome IS NULL
    OR terminal_outcome IN ('answered', 'refused', 'interrupted', 'exited', 'abandoned')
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

CREATE UNIQUE INDEX one_open_managed_turn
ON managed_turns(child_instance_id)
WHERE state != 'closed';

CREATE INDEX managed_turns_parent ON managed_turns(parent_instance_id, started_at);

-- 4. Monotonic compact card projection metadata (#28).
--    Compact progress metadata ONLY; raw or redacted screen excerpts are strictly forbidden.
CREATE TABLE card_projections (
  instance_id TEXT PRIMARY KEY REFERENCES instances(instance_id),
  turn INTEGER NOT NULL DEFAULT 0 CHECK (turn >= 0),
  revision INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0),
  label TEXT NULL,
  updated_at INTEGER NOT NULL
);

-- 5. Atomic spawn capacity reservations & orphan tracking (#31).
--    Unreleased rows (released_at IS NULL) count toward per-parent and global spawn quotas.
CREATE TABLE spawn_reservations (
  reservation_id TEXT PRIMARY KEY,
  operation_id TEXT NOT NULL UNIQUE REFERENCES operations(operation_id),
  parent_instance_id TEXT NOT NULL REFERENCES instances(instance_id),
  session_id TEXT NOT NULL REFERENCES workspace_sessions(session_id),
  child_instance_id TEXT NULL REFERENCES instances(instance_id),
  pane_id TEXT NULL,
  kind TEXT NOT NULL,
  worktree_root TEXT NULL,
  is_write_task INTEGER NOT NULL DEFAULT 0 CHECK (is_write_task IN (0, 1)),
  state TEXT NOT NULL CHECK (
    state IN (
      'reserving',
      'creating',
      'unverified_identity',
      'persist_failed',
      'active',
      'orphan',
      'released'
    )
  ),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  released_at INTEGER NULL
);

CREATE INDEX spawn_reservations_active_parent
ON spawn_reservations(parent_instance_id)
WHERE released_at IS NULL;

CREATE INDEX spawn_reservations_active_global
ON spawn_reservations(state)
WHERE released_at IS NULL;

CREATE INDEX spawn_reservations_worktree
ON spawn_reservations(worktree_root)
WHERE released_at IS NULL AND is_write_task = 1 AND worktree_root IS NOT NULL;

CREATE INDEX spawn_reservations_child
ON spawn_reservations(child_instance_id)
WHERE child_instance_id IS NOT NULL;
