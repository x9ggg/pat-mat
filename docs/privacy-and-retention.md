# Privacy, Data Retention, and Cost Boundaries

This document explains what `patmat` stores on disk, how long records are retained, what `patmat` guarantees it **never** persists, how that differs from external model providers and terminal hosts, which commands can incur model costs, and how upgrades and uninstallation handle your personal data.

## 1. Local Storage Inventory

`patmat` separates user configuration from runtime state (paths below show macOS/Linux defaults; on Windows, personal config lives under `%APPDATA%\patmat\config.toml`, private state under `%LOCALAPPDATA%\patmat\state`, and local IPC uses a per-user owner-only Named Pipe `\\.\pipe\patmat-*` with `Local\patmat-lock-*` locks):

| Path | Kind | Purpose | Default Lifecycle |
| :--- | :--- | :--- | :--- |
| `~/.config/patmat/config.toml` | Personal config | Custom spawn presets, card/naming defaults, concurrency limits, optional `[relay]` settings, and `[retention]` windows. | **Never auto-expired**; preserved across upgrades and default `patmat uninstall`. |
| `~/.local/state/patmat/state.sqlite3` | Local SQLite DB (`WAL`, schema v7) | `asks`, `replies`, `notices`, `deliveries`, `instances`, `operations`, `long_term_cards`, `management_clients`, Phase 2 metadata tables (`after_start_states`, `managed_turns`, `card_projections`, `spawn_reservations`), and Phase 3 tables (`delivery_queue` including transient `pending_raw_body` for queued `tell` notices cleared to `NULL` on terminal state, `target_queue_states`, `task_results_meta`, `result_revisions`, `delivery_resolutions`, and `notification_jobs`). | History pruned automatically on daemon startup and periodically per `[retention]` (`Store::run_cleanup_with_policy`); completed auto-results honor `answered_ask_days`; `long_term_cards` and active `management_clients` **never auto-expire**. |
| `~/.local/state/patmat/backups/state-v*.sqlite3` | Pre-migration backups | Automatic online SQLite snapshots taken before schema upgrades. | Keeps newest `max_migration_backups` copies (default `2`) by count only (no 7-day age wipe); matches only managed regular `state-v*.sqlite3` backups and never touches `backups/install/` or symlinks. |
| `~/.local/state/patmat/backups/install/` | Installer file backups | Immutable timestamped backups captured before installer edits to user configs. | Preserved across upgrades and default `patmat uninstall`; never pruned by SQLite migration-backup retention. |
| `~/.local/state/patmat/credentials/<client-id>.token` | Private `0600` credentials | Paired Desktop management client tokens (never written into Desktop app config files). | Retained until `patmat manage revoke <client-id>` or explicit `--purge-data`. |
| `~/.local/state/patmat/logs/daemon.log` | Redacted daemon log | Structured 10-field operational diagnostics (`timestamp`, `direction`, `method`, `request_id`, `operation_id`, `host`, `stage`, `error_code`, `duration_ms`, `byte_count`). | Mode `0600`, rotated above 1 MiB (up to 5 files); contains **no** message bodies, screen text, or tokens. |
| `~/.local/state/patmat/install-manifest.json` | Installer ownership record | SHA-256 checksums of installer-managed shims, sidebar entries, mods, service units, and pointers so upgrades/uninstall never overwrite user edits. | Updated on `patmat install` / `patmat uninstall` (retained with empty `entries` after default uninstall so repeated uninstalls never re-enter legacy Phase 1 removal; deleted on `--purge-data`). |
| `~/.local/state/patmat/service-state.json` | Service lifecycle state | Private `0600` daemon generation, PID/binary metadata, manual-stop login-session suppression marker, and redacted `last_error`. | Updated on daemon lifecycle transitions; preserved across restarts/uninstall; deleted on `--purge-data`. |
| `~/.local/state/patmat/queue-resume-gate.json` | Pre-reinstall pause gate | Private `0600` (bounded `<= 256 KiB`) pause gate armed on uninstall/reinstall with redacted `pending_snapshot`, `max_paused_queue_seq`, and independent schema v6 notification fields `max_paused_notification_seq` and `pending_notification_count`. Contains **zero** message bodies, screen text, dialog inputs, or credentials. | Persisted on uninstall/reinstall until explicitly confirmed via `patmat daemon resume-queue --confirm`; deleted on `--purge-data`. |
| `~/.local/state/patmat/exec-handles/*.json` | Detached execution handles | Private `0600` descriptors inside `0700` `exec-handles/` for cross-restart verification of detached `dsh-bridge` ACP sessions (PIDs, start times, generation, socket path, session/turn IDs). | Strictly redacted (zero prompts, bodies, screen text, or credentials); removed on clean close/reconcile or `--purge-data`. |
| `~/.local/state/patmat/dsh-homes/dh-*` | Isolated `dsh` homes | Per-instance `0700` isolated `HOME` directories for formal `dsh` ACP instances so user `$HOME/.dsh` is untouched. | Cleaned up when the `dsh` instance closes or on `--purge-data`. |
| `/private/tmp/patmat-<uid>/patmatd.sock` | Runtime IPC socket | Local `0600` UNIX domain socket inside private `0700` runtime directory `/private/tmp/patmat-<uid>/` (Linux: `${XDG_RUNTIME_DIR:-/tmp}/patmat-<uid>/patmatd.sock`; Windows: owner-only Named Pipe `\\.\pipe\patmat-*`). Optional host-permitted `relay/relay.json` (`0600`, disabled by default) is removed when relay is disabled or stopped. | Ephemeral while the daemon is active; passive `patmat daemon status` and `patmat daemon stop` perform zero directory/lock writes when absent and never start the daemon. |
| `<runtime_dir>/loopback.token`, `<runtime_dir>/loopback.addr` | Optional loopback HTTP runtime state | Ephemeral per-startup random bearer token (`loopback.token`) and bound `127.0.0.1:<port>` address (`loopback.addr`) written ONLY when `[network]` loopback HTTP entry is explicitly enabled (`0600` on Unix / owner-only DACL on Windows). Never written into config files, logs, or install backups. | Created on daemon start while loopback HTTP is enabled, removed on clean shutdown, and verified/replaced on restart (prior daemon tokens are invalid after restart). |
| `~/.local/state/patmat/daemon.lock`, `~/.local/state/patmat/spawn.lock` | Runtime lock files | Private `0600` lock files for single-instance daemon lifetime (`daemon.lock`) and serialized on-demand startup (`spawn.lock`). | Retained in state dir while installed; checked before daemon start or `--purge-data`. |

When `PATMAT_MCP_LOG` is explicitly set by a user or test harness, MCP server logging emits only the same 10 redacted structured fields — never request/reply bodies, screen captures, or management tokens.

## 2. Zero Screen and Interactive-Input Persistence

`patmat` strictly enforces **zero persistence of terminal screen excerpts and interactive prompt inputs**:

- Raw terminal captures, redacted screen excerpts, live pane tails, interactive dialog prompts, keystroke drafts, and `answer` inputs are **never** written to:
  - SQLite tables (`asks`, `replies`, `notices`, `deliveries`, `operations`, `long_term_cards`, Phase 2 tables, or Phase 3 tables including `delivery_queue`, `delivery_resolutions`, `task_results_meta`, `result_revisions`, and schema v6 `notification_jobs`),
  - SQLite `-wal` / `-shm` journals,
  - `daemon.log`, `PATMAT_MCP_LOG`, `service-state.json`, `queue-resume-gate.json`, or `exec-handles/*.json`, or
  - pre-migration SQLite `backups/state-v*.sqlite3`.
- Before writing structured JSON columns (`deliveries.evidence_json`, `asks.execution_evidence_json`, `operations.outcome_json`), `patmat-core` validates payloads against strict scalar allowlists (`PERSISTED_EVIDENCE_ALLOWED_KEYS`, `PERSISTED_ERROR_ALLOWED_KEYS`) and rejects any forbidden screen/dialog/input key (`FORBIDDEN_PERSISTED_KEYS`, such as `screen`, `raw_screen`, `redacted_screen`, `screen_content`, `raw_output`, `raw_lines`, `redacted_lines`, `redacted_text`, `answer_input`, `answer_text`, `dialog_input`, `raw_keys`).
- For schema v6+ `notification_jobs.payload_json`, `patmat-store` additionally enforces `validate_notification_job_payload_json` (plus `validate_persisted_outcome_json`): a flat JSON object `<= 4096` bytes with scalar values `<= 512` bytes, zero control characters, and **only** the 16 allowlisted non-sensitive metadata keys in `NOTIFICATION_JOB_PAYLOAD_ALLOWED_KEYS` (detailed below). Zero terminal screen text, zero unsent drafts, zero dialog-answer inputs, zero full reply bodies, and zero credentials are ever stored in `notification_jobs`.
- Prompt-bounded restricted text answers (`prompt_text` for `answer` and `answer_dialog`) enforce strict transport and side-channel boundaries:
  - **Direct IPC only (zero relay/loopback transport)**: `Method::Answer` carrying `prompt_text` is strictly forbidden over both private file-relay (so `prompt_text` is never written into transient `relay/requests/` files) and optional loopback HTTP; both client-side direct-only connection enforcement and daemon-side transport allowlists fail closed with `not_authorized`.
  - **Redacted `operations.args_sha256`**: `answer` and `answer_dialog` operations hash only a redacted canonical form (`canonical_args_redacted_for_persistence()`) that omits `prompt_text` plaintext, raw digests, and byte length, preventing offline dictionary guessing or length inference from SQLite or migration backups.
  - **Omitted `byte_count` in logs**: `daemon.log` (across direct IPC, private file-relay, and loopback HTTP) and `PATMAT_MCP_LOG` (both inbound `tools/call` and outbound `tools/call:answer` / `tools/call:answer_dialog`) omit `byte_count` (`null`) for `answer` and `answer_dialog` so payload byte lengths cannot leak `prompt_text` length as a side channel.
- Persisted error messages strip ANSI escape sequences and are length-clamped; immediate-exit host spawn errors never read or embed terminal screen content.

### Schema v6 `notification_jobs` Table (Collected Fields & Privacy Boundary)

Phase 3 schema v6 (`0006_notification_jobs.sql`, `PRAGMA user_version = 6`) adds the `notification_jobs` table to support input-protected deferred initiator notifications, exact-generation compare-and-swap (preventing stale receipts from overwriting newer `correction` notifications), startup crash recovery, and independent pre-reinstall cutoffs (preserving the legacy `notifications` table as a compatibility projection for `ask`-backed kinds).

Exact fields stored in `notification_jobs` (13 columns):

| Column | Type / Constraint | Purpose |
| :--- | :--- | :--- |
| `seq` | `INTEGER PRIMARY KEY AUTOINCREMENT` | Strictly monotonic job sequence used for per-target ordering and independent `queue-resume-gate.json` pause cutoffs. |
| `task_id` | `TEXT NOT NULL` (non-empty) | Referenced `ask` or `tell` identifier (no foreign key to `asks(id)` so `tell` `target_closed` jobs persist cleanly). |
| `task_kind` | `'ask' \| 'tell'` | Underlying task category for retention and projection rules. |
| `notification_kind` | `'success' \| 'refusal' \| 'failure' \| 'correction' \| 'target_closed'` | Logical notification category; `UNIQUE(task_id, notification_kind, revision_seq)` enforces exact-generation identity. |
| `revision_seq` | `INTEGER NOT NULL DEFAULT 0` (`>= 0`) | Result/correction generation sequence (`0` for non-revisioned kinds). |
| `target_instance_id` | `TEXT NOT NULL REFERENCES instances(instance_id)` | Original initiator instance bound to receive the notification (ended targets never redirect to replacements). |
| `state` | `'pending' \| 'claimed' \| 'delivered' \| 'failed' \| 'skipped' \| 'unknown'` | Durable delivery lifecycle state (with SQLite `CHECK` constraints enforcing timestamp consistency). |
| `created_at` | `INTEGER NOT NULL` | UTC millisecond timestamp when the notification job was enqueued. |
| `claimed_at` | `INTEGER NULL` | UTC millisecond timestamp when delivery was claimed (`NULL` while `pending`). |
| `finished_at` | `INTEGER NULL` | UTC millisecond timestamp when delivery reached a terminal state (`delivered`, `failed`, `skipped`, or `unknown`). |
| `error_code` | `TEXT NULL` | Bounded redacted error or skip code (for example `suppressed_by_initiator_pull`, `superseded_by_correction`, `stale_instance`, `interrupted_during_notify`). |
| `close_reason` | `TEXT NULL` (`<= 128` bytes, sanitized) | Bounded non-sensitive close reason for `target_closed` feedback. |
| `payload_json` | `TEXT NULL` (`<= 4096` bytes, flat scalar JSON) | Optional non-sensitive structured metadata strictly allowlisted by `NOTIFICATION_JOB_PAYLOAD_ALLOWED_KEYS` (`affected_kind`, `actual_outcome`, `previous_state`, `close_reason`, `closed_target_instance_id`, `target_address`, `target_kind`, `target_pane_id`, `target_name`, `subject`, `turn`, `message_kind`, `outcome_label`, `auto_result_kind`, `origin_address`, `error_code`; each string `<= 512` bytes, zero control characters). |

### Schema v7 Refinements (`0007_phase3_review_fixes.sql`)

Phase 3 schema v7 (`0007_phase3_review_fixes.sql`, `PRAGMA user_version = 7`) extends `task_results_meta.auto_result_kind` with `'refused'`, extends `managed_turns.terminal_outcome` with `'clarification'` and `'auto_failed'` (preserving strict separation from manual `'abandoned'`), and adds nullable `delivery_queue.pending_raw_body` for pending `tell` notices (carrying the exact same retention boundary as `rendered_envelope` and cleared to `NULL` on terminal state). Zero screen excerpts, drafts, or dialog-answer inputs are ever persisted.

Original reply and auto-result bodies stay in existing `replies`, `task_results_meta`, and `result_revisions` tables. `notification_jobs` **never** persists screen text, unsent drafts, dialog prompts/answer inputs, raw transcripts, or credentials. On daemon crash recovery (`recover_notification_jobs_on_startup_in_tx`), in-flight `claimed` rows transition to `unknown` (`interrupted_during_notify`, never auto-resent), while `pending` v6 jobs remain `pending` for post-restart target/pause/gate re-verification.

### What `patmat` Does NOT Control (External Providers, CLIs, and Terminal Hosts)

`patmat`'s zero-persistence guarantee applies strictly to files owned by `patmat` (`~/.config/patmat/` and `~/.local/state/patmat/`). It does **not** control data retained by external tools you collaborate with:

- **Coding Agent CLIs and Model Providers**: Tools such as `codex`, `claude`, `agy`, `grok`, `kimi`, `gemini`, `dsh`, and paired Desktop apps maintain their own local conversation histories, caches, and telemetry (for example under `~/.codex/`, `~/.claude/`, `~/.gemini/`, or macOS Application Support folders), and transmit prompts, tool outputs, and replies to their respective model providers under each provider's terms and retention policy.
- **Terminal Hosts (`herdr` and Herdr app / `hc`)**: Terminal emulators and session managers maintain pane scrollback buffers and session metadata in memory or their own host state directories.
- **Interactive Confirmation**: When a peer agent pauses for approval or interactive input, anything you type directly in that agent's pane is handled by the terminal host and that CLI, not stored by `patmat`.

## 3. Configurable History Retention (`[retention]`)

By default, `patmat` keeps the Phase 1 SQLite retention windows and automatically runs cleanup on daemon startup and periodically while running.

You can customize retention windows in `~/.config/patmat/config.toml` under `[retention]` (all values must be positive integers `>= 1`):

```toml
schema_version = 1

[retention]
notice_days = 7            # one-way `tell` notices (default: 7 days)
tombstone_days = 7         # ended pane tombstones & detached operations (default: 7 days)
ended_instance_days = 30   # ended instances, v2 metadata, closed/revoked management history (default: 30 days)
answered_ask_days = 30     # answered or failed asks and their replies/deliveries (default: 30 days)
open_ask_days = 90         # unanswered open asks (default: 90 days)
max_migration_backups = 2  # newest pre-migration SQLite backups kept in backups/ (default: 2; count-based only)
```

`max_migration_backups` applies strictly by count to managed regular `backups/state-v*.sqlite3` migration snapshots (there is no 7-day age wipe), and never touches `~/.local/state/patmat/backups/install/`, symlinks, or unrelated files.

### Retention & Cleanup Policy for Schema v6 `notification_jobs`

Inside `Store::run_cleanup_with_policy`, `prune_expired_notification_jobs_in_tx` runs **before** ended `instances` cleanup (so expired or dead-target notification jobs do not pin ended `instances` rows indefinitely, while `instances` cleanup retains `AND instance_id NOT IN (SELECT target_instance_id FROM notification_jobs)` to keep `PRAGMA foreign_key_check` clean):

- **Terminal `ask` notification jobs** (`task_kind = 'ask'`, `state IN ('delivered', 'failed', 'skipped', 'unknown')`, `finished_at IS NOT NULL`): pruned once `finished_at` is older than `answered_ask_days` (default `30` days).
- **Terminal `tell` notification jobs** (`task_kind = 'tell'`, `state IN ('delivered', 'failed', 'skipped', 'unknown')`, `finished_at IS NOT NULL`): pruned once `finished_at` is older than `notice_days` (default `7` days).
- **Stale or undeliverable `pending` notification jobs**: pruned if `created_at` is older than `open_ask_days` (default `90` days), if `target_instance_id` ended more than `ended_instance_days` ago (default `30` days), or if a `task_kind = 'ask'` job's parent row in `asks` has already expired and been deleted.
- **Protected active jobs**: in-flight `claimed` jobs and in-window `pending` jobs targeting live instances are **never** pruned automatically.

### Items That Never Auto-Expire

Automatic retention cleanup **never** deletes:

1. **Long-term agent cards (`long_term_cards`)** — persistent card names/roles saved for panes and projects.
2. **User configuration (`~/.config/patmat/config.toml`)** — including custom `[presets.*]`, `[naming]`, `[card]`, `[concurrency]`, and `[retention]`.
3. **Active paired management clients (`management_clients` with `revoked_at IS NULL`)** and their `0600` credentials — these stay valid until explicitly revoked via `patmat manage revoke <client-id>`.
4. **Installer config backups (`~/.local/state/patmat/backups/install/`)** — never removed by SQLite migration-backup pruning.
5. **Unclosed managed turns (`state != 'closed'`) and turn-number watermarks of still-live sub-agents** — active/`awaiting_reply`/`stopping` turns are exempt from `open_ask_days` expiry, and a live sub-agent's latest `MAX(turn)` watermark row is retained while it remains alive so turn numbering never resets after older closed turns expire.

If `~/.config/patmat/config.toml` contains syntax or validation errors, the daemon preserves the original file untouched, logs a redacted warning to `daemon.log`, and falls back to the built-in default retention windows (7 / 7 / 30 / 30 / 90 days, 2 backups) rather than failing to start or deleting data unexpectedly. Validate edits at any time with:

```bash
patmat presets --validate
```

## 4. Cost Boundaries

`patmat` itself is local and free, but asking or spawning an agent triggers inference in the target CLI's model account.

- **Strictly zero-cost (never invokes paid models)**:
  - Diagnostics & discovery: `patmat doctor`, `patmat doctor --no-start`, `patmat me`, `patmat who`, `patmat find`, `patmat presets`, `patmat presets --validate`
  - Result lookup & card updates: `patmat result`, `patmat card`
  - Lifecycle & setup inspection: `patmat daemon status|stop|restart`, `patmat install --dry-run`, `patmat uninstall --dry-run`, `patmat version`, `patmat pointer`, and `<subcommand> --help` / `-h`
  - Management inspection & pairing: `patmat manage who`, `patmat manage peek`, `patmat manage tasks`, `patmat manage result`, `patmat manage cancel`, `patmat manage connections`, `patmat manage pair`, `patmat manage upgrade`, `patmat manage revoke`, `patmat manage session`, `patmat manage desktop-plan`, and `patmat daemon resume-queue --dry-run`
  - Note: `patmat doctor` checks CLI login status passively without calling any model API; when no reliable local signal exists, it reports `unknown` honestly.
- **Can incur external model costs**:
  - `patmat ask`, `patmat tell`, `patmat spawn`, `patmat manage ask`, `patmat manage send`, `patmat manage start` (and their MCP equivalents) deliver prompts to a live agent or start a new agent session.
  - `patmat steer`, `patmat answer`, `patmat manage answer`, and `patmat manage resolve-delivery --action redispatch` (and their MCP equivalents) inject supplementary guidance into an active or `awaiting_reply` sub-agent turn, submit a structured choice to an interactive prompt, or re-dispatch a confirmed-unreceived task, allowing the target CLI to continue model/tool execution.
  - `patmat selftest` runs real isolated end-to-end agent turns and therefore refuses to start without explicit paid confirmation (`--yes` or `--confirm-paid`, or interactive TTY confirmation).

## 5. Upgrades, Uninstall, and Explicit Personal-Data Purge

### Upgrades (`patmat install`)

Re-running `install.sh` or `patmat install` upgrades binaries and installer-owned integration hooks while preserving:
- `~/.config/patmat/config.toml` (all custom presets and `[retention]` settings),
- `long_term_cards` and unexpired SQLite records,
- active management pairings and credentials, and
- any user-modified files recorded in `install-manifest.json` (skipped rather than overwritten).

### Default Uninstall (`patmat uninstall`)

Default `patmat uninstall` removes **only** artifacts whose ownership and digest are verified in `install-manifest.json` (`~/.local/bin/patmat`, untouched skill symlinks, untouched pointer blocks, untouched herdr sidebar / Herdr app mod entries). Only when `install-manifest.json` is absent (migrating from a manifest-less Phase 1 install such as `v0.1.0` / `938b06b`) does it fall back to the known Phase 1 (`v0.1.0` / `938b06b`) digest and standard-shape migration rule (matching released Phase 1 card pointers, standard Phase 1 Codex MCP / herdr sidebar blocks, and known Phase 1 Herdr app cards mod `main.js` / `mod.json` SHA-256 digests; Antigravity allow rules require manifest evidence). Any untracked or user-modified configs are preserved untouched, and default uninstall retains `install-manifest.json` (with empty `entries: []` when cleared) so repeated uninstalls never re-enter legacy Phase 1 removal. It deletes **zero personal data** and prints a transparent `Left in place:` summary listing:
- `~/.config/patmat/` (user config & custom presets),
- saved `long_term_cards` count and names (if any),
- `~/.local/state/patmat/` (SQLite history, logs, migration backups, and `backups/install/`),
- active management pairings (with the exact `patmat manage revoke <client-id>` command), and
- the repository checkout directory.

Pass `--dry-run` (and optionally `--json`) to preview uninstall with **zero filesystem writes** (even SQLite inspection uses read-only `immutable=1` mode and never creates `-wal`/`-shm` files, checkpoints the DB, or starts the daemon). When `state.sqlite3-wal` contains uncheckpointed writes (`completeness: "main_database_only"`), or when the database is unreadable/corrupt/symlinked, WAL-only without `state.sqlite3`, or `credentials/`-only without a verifiable database (`completeness: "unavailable"`), `Left in place:` omits definitive counts (the `count` field is omitted or `null` in `--json`), merges metadata-only `credentials/` filenames (`.token`/`.cred`/`.key` without reading contents) as unverified candidates when `patmat-rs` is compiled, and never falsely reports `0` or `no active pairings found`. Before `patmat-rs` is compiled, `scripts/patmat` runs a zero-write basic preview (`preview_level: "basic"`) without invoking `cargo`, `herdr`, `hc`, or the daemon: it skips strict TOML/JSON pre-parsing, manifest SHA-256 diffing, and SQLite/WAL reads (in non-purge `uninstall --dry-run`, it marks `long_term_cards` and `active_management_pairings` with `completeness: "unavailable"` and `count` omitted when DB/WAL or a dangling/non-directory/uninspectable state directory is detected, and marks `active_management_pairings` when `credentials/` is detected, while a valid symlink to an empty inspectable state directory triggers `completeness: "unavailable"` only on `--purge-data --dry-run`'s conservative `desktop_app_configs` reminder) while still rejecting non-test `PATMAT_INSTALL_STATE_DIR` overrides on `--purge-data --dry-run`:

```bash
patmat uninstall --dry-run
patmat uninstall --dry-run --json
```

### Pre-Reinstall Queue & Notification Pause Gate (`queue-resume-gate.json`)

When `patmat uninstall` runs with preserved personal data (or `patmat install --pause-old-queue` is passed), `patmat` writes a private `0600` (bounded `<= 256 KiB`) `~/.local/state/patmat/queue-resume-gate.json` record so reinstalling or re-enabling login auto-start never silently dispatches pre-uninstall work. The record stores strictly redacted counts/IDs (zero message bodies, screen text, dialog inputs, or credentials) and tracks **two independent sequence cutoffs**:

- **`max_paused_queue_seq`** (`Option<i64>`, `delivery_queue.seq`):
  - `Some(0)`: confirmed empty `delivery_queue` at uninstall time -> new post-reinstall queued items (`seq > 0`) dispatch normally without manual confirmation.
  - `Some(N)` (`N > 0`): holds pre-uninstall queued items (`seq <= N`) until explicit confirmation, while new items (`seq > N`) on unblocked targets continue normally.
  - `None` (legacy gate file or incomplete/unreadable WAL snapshot): fail-closed — pauses **all** queued items until explicit confirmation.
- **`max_paused_notification_seq`** (`Option<i64>`, `notification_jobs.seq`, independent of `delivery_queue.seq`) and **`pending_notification_count`** (`Option<usize>`):
  - `Some(0)` (with `pending_notification_count: Some(0)`): confirmed empty `notification_jobs` (or pre-v6 schema without the table) at arm time -> new notification jobs (`seq > 0`) deliver normally without requiring manual confirmation.
  - `Some(N)` (`N > 0`): holds pre-uninstall notification jobs (`seq <= N`) pending explicit confirmation while allowing new notification jobs (`seq > N`) on unpaused targets.
  - `None` (omitted in legacy gate files or incomplete/unreadable WAL snapshots): fail-closed — pauses **all** `pending` notification jobs until explicit confirmation.
  - `pending_notification_count` records the count of `pending` v6 `notification_jobs` observed when the gate was armed (`None` on legacy/incomplete snapshots) and is surfaced in `patmat daemon resume-queue --dry-run` / `--confirm` diagnostics.

If `queue-resume-gate.json` is unreadable or corrupt on daemon startup, the daemon fails closed and pauses dispatch until repaired or confirmed. Running `patmat daemon resume-queue --confirm` persists the confirmed gate before waking eligible queue targets and eligible notification targets (excluding ended instances and revoked management clients), and **never** clears or unpauses unresolved `delivery_unknown` targets (which remain isolated for explicit `patmat manage resolve-delivery`).

### Explicit Personal-Data Purge (`patmat uninstall --purge-data`)

Deleting personal data requires the explicit `--purge-data` opt-in flag:

1. Preview exactly what will be removed without touching disk:
   ```bash
   patmat uninstall --purge-data --dry-run
   ```
2. **External Desktop MCP configs**: `patmat uninstall --purge-data` never edits external Desktop app MCP configuration files. When compiled `patmat-rs` runs `--purge-data` (or `--purge-data --dry-run`), `Left in place:` includes a `desktop_app_configs` reminder whenever active pairings exist or pairing authorization cannot be fully verified (`completeness: "main_database_only"` or `"unavailable"`, with `count` omitted or `null`); in unbuilt basic preview (`preview_level: "basic"`), `--purge-data --dry-run` conservatively includes `desktop_app_configs` (`completeness: "unavailable"`, `count` omitted) whenever DB/WAL files, `credentials/`, related state symlinks, or an uninspectable state directory are detected. Revoke pairings (`patmat manage revoke <client-id>`) and remove any manual `patmat-manage` entries from your Desktop app MCP configs if desired.
3. Stop the running daemon first (if the daemon is still running, `--purge-data` fails closed **before** deleting any files; if a prior `patmat uninstall` already removed `~/.local/bin/patmat` from `PATH`, run these commands via `./scripts/patmat` from the retained repository checkout):
   ```bash
   patmat daemon stop
   patmat uninstall --purge-data
   ```
4. **Symlink safety**: On Unix, if `~/.config/patmat` or `~/.local/state/patmat` is a symlink pointing into an external directory (such as a dotfiles repository), `--purge-data` unlinks **only** the symlink itself and preserves the external target directory and its contents (both compiled and unbuilt `--purge-data --dry-run` previews explicitly state that only the symlink is unlinked and the external target directory is preserved). Likewise, symlinked entries inside `~/.local/state/patmat` (such as a symlinked `credentials/` directory pointing outside the state directory) are unlinked without deleting external target directories, while local state is removed (and both compiled and unbuilt `--purge-data --dry-run` previews reflect that distinction). On Windows, `patmat uninstall --purge-data` refuses to proceed fail-closed if `%LOCALAPPDATA%\patmat\state` or any of its ancestors is a symbolic link, NTFS junction, mount point, or other reparse point. The `--purge-data --dry-run` preview reports the same blocking condition before inspecting state files or active-work inventory, and both the link and the external target are preserved untouched. Restore the state directory to a trusted regular directory and stop the daemon before retrying.

## Related Docs

- [Troubleshooting Reference](troubleshooting.md)
- [Claude Desktop Setup & Security](desktop/claude.md)
- [Antigravity Desktop Setup & Security](desktop/antigravity.md)
- [Codex Desktop Setup & Security](desktop/codex.md)
- [DeepSeek Harness Desktop Setup & Security](desktop/deepseek.md)
