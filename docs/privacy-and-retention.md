# Privacy, Data Retention, and Cost Boundaries

This document explains what `patmat` stores on disk, how long records are retained, what `patmat` guarantees it **never** persists, how that differs from external model providers and terminal hosts, which commands can incur model costs, and how upgrades and uninstallation handle your personal data.

## 1. Local Storage Inventory

`patmat` separates user configuration from runtime state:

| Path | Kind | Purpose | Default Lifecycle |
| :--- | :--- | :--- | :--- |
| `~/.config/patmat/config.toml` | Personal config | Custom spawn presets, card/naming defaults, concurrency limits, and `[retention]` windows. | **Never auto-expired**; preserved across upgrades and default `patmat uninstall`. |
| `~/.local/state/patmat/state.sqlite3` | Local SQLite DB (`WAL`) | `asks`, `replies`, `notices`, `deliveries`, `instances`, `operations`, `long_term_cards`, `management_clients`, and Phase 2 metadata tables. | History pruned automatically on daemon startup and periodically per `[retention]`; `long_term_cards` and active `management_clients` **never auto-expire**. |
| `~/.local/state/patmat/backups/state-v*.sqlite3` | Pre-migration backups | Automatic online SQLite snapshots taken before schema upgrades. | Keeps newest `max_migration_backups` copies (default `2`) by count only (no 7-day age wipe); matches only managed regular `state-v*.sqlite3` backups and never touches `backups/install/` or symlinks. |
| `~/.local/state/patmat/backups/install/` | Installer file backups | Immutable timestamped backups captured before installer edits to user configs. | Preserved across upgrades and default `patmat uninstall`; never pruned by SQLite migration-backup retention. |
| `~/.local/state/patmat/credentials/<client-id>.token` | Private `0600` credentials | Paired Desktop management client tokens (never written into Desktop app config files). | Retained until `patmat manage revoke <client-id>` or explicit `--purge-data`. |
| `~/.local/state/patmat/logs/daemon.log` | Redacted daemon log | Structured 10-field operational diagnostics (`timestamp`, `direction`, `method`, `request_id`, `operation_id`, `host`, `stage`, `error_code`, `duration_ms`, `byte_count`). | Mode `0600`, rotated above 1 MiB (up to 5 files); contains **no** message bodies, screen text, or tokens. |
| `~/.local/state/patmat/install-manifest.json` | Installer ownership record | SHA-256 checksums of installer-managed shims, sidebar entries, mods, and pointers so upgrades/uninstall never overwrite user edits. | Updated on `patmat install` / `patmat uninstall` (retained with empty `entries` after default uninstall so repeated uninstalls never re-enter legacy Phase 1 removal; deleted on `--purge-data`). |
| `/private/tmp/patmat-<uid>/patmatd.sock` | Runtime IPC socket | Local `0600` UNIX domain socket inside private `0700` runtime directory `/private/tmp/patmat-<uid>/`. | Ephemeral while the daemon is active; passive `patmat daemon status` and `patmat daemon stop` perform zero directory/lock writes when absent and never start the daemon. |
| `~/.local/state/patmat/daemon.lock`, `~/.local/state/patmat/spawn.lock` | Runtime lock files | Private `0600` lock files for single-instance daemon lifetime (`daemon.lock`) and serialized on-demand startup (`spawn.lock`). | Retained in state dir while installed; checked before daemon start or `--purge-data`. |

When `PATMAT_MCP_LOG` is explicitly set by a user or test harness, MCP server logging emits only the same 10 redacted structured fields — never request/reply bodies, screen captures, or management tokens.

## 2. Zero Screen and Interactive-Input Persistence

`patmat` strictly enforces **zero persistence of terminal screen excerpts and interactive prompt inputs**:

- Raw terminal captures, redacted screen excerpts, live pane tails, interactive dialog prompts, keystroke drafts, and `answer` inputs are **never** written to:
  - SQLite tables (`asks`, `replies`, `notices`, `deliveries`, `operations`, `long_term_cards`, or Phase 2 tables),
  - SQLite `-wal` / `-shm` journals,
  - `daemon.log` or `PATMAT_MCP_LOG`, or
  - pre-migration SQLite `backups/state-v*.sqlite3`.
- Before writing structured JSON columns (`deliveries.evidence_json`, `asks.execution_evidence_json`, `operations.outcome_json`), `patmat-core` validates payloads against strict scalar allowlists (`PERSISTED_EVIDENCE_ALLOWED_KEYS`, `PERSISTED_ERROR_ALLOWED_KEYS`) and rejects any forbidden screen/dialog/input key (`FORBIDDEN_PERSISTED_KEYS`, such as `screen`, `raw_screen`, `redacted_screen`, `screen_content`, `raw_output`, `raw_lines`, `redacted_lines`, `redacted_text`, `answer_input`, `answer_text`, `dialog_input`, `raw_keys`).
- Persisted error messages strip ANSI escape sequences and are length-clamped; immediate-exit host spawn errors never read or embed terminal screen content.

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
  - Management inspection & pairing: `patmat manage who`, `patmat manage result`, `patmat manage connections`, `patmat manage pair`, `patmat manage revoke`
  - Note: `patmat doctor` checks CLI login status passively without calling any model API; when no reliable local signal exists, it reports `unknown` honestly.
- **Can incur external model costs**:
  - `patmat ask`, `patmat tell`, `patmat spawn`, `patmat manage ask` (and their MCP equivalents) deliver prompts to a live agent or start a new agent session.
  - `patmat steer` and `patmat answer` (and their MCP equivalents) inject supplementary guidance into an active or `awaiting_reply` sub-agent turn or submit a structured choice to an interactive prompt, allowing the target CLI to continue model/tool execution.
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
4. **Symlink safety**: If `~/.config/patmat` or `~/.local/state/patmat` is a symlink pointing into an external directory (such as a dotfiles repository), `--purge-data` unlinks **only** the symlink itself and preserves the external target directory and its contents (both compiled and unbuilt `--purge-data --dry-run` previews explicitly state that only the symlink is unlinked and the external target directory is preserved). Likewise, symlinked entries inside `~/.local/state/patmat` (such as a symlinked `credentials/` directory pointing outside the state directory) are unlinked without deleting external target directories, while local state is removed (and both compiled and unbuilt `--purge-data --dry-run` previews reflect that distinction).

## Related Docs

- [Troubleshooting Reference](troubleshooting.md)
- [Claude Desktop Setup & Security](desktop/claude.md)
- [Antigravity Desktop Setup & Security](desktop/antigravity.md)
- [Codex Desktop Setup & Security](desktop/codex.md)
- [DeepSeek Harness Desktop Setup & Security](desktop/deepseek.md)
