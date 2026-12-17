# pat&mat Troubleshooting Reference

`patmat doctor` runs 7 diagnostic layers in order and prints a link to this reference whenever any check fails (`!!`), warns (`!`), or returns `unknown` (`??`).

Start by running passive diagnostics (never starts the daemon, never wakes hosts, never incurs model costs):

```bash
patmat doctor --no-start
patmat doctor --no-start --json
```

When you are ready to verify live daemon and host connectivity, run `patmat doctor` (without `--no-start`).

---

## 1. `patmat doctor` Diagnostic Layers

### Layer 1: `install`

- **`patmat` not on `PATH` or duplicate `patmat` binaries**:
  - Run `patmat install --dry-run` to inspect planned actions, then `patmat install`.
  - Add `~/.local/bin` to your shell `PATH` and remove stale duplicate `patmat` shims earlier on `PATH`.
- **`patmat-rs` binary missing or stale**:
  - Verify build prerequisites (`rustc >= 1.85.0`, `cargo`, `/usr/bin/clang`, `/usr/bin/ar`) or set `PATMAT_BIN` to a prebuilt executable, then re-run `patmat install`.
- **Manifest version drift (`source_conflict` / `manifest_version_mismatch`, non-blocking warning)**:
  - `install-manifest.json` records a different `patmat_version` than the running `patmat` binary in the same checkout (e.g., after updating the repo without re-running installation). Run `patmat install` to realign installed files and the ownership manifest. `cards_mod` checks actual checkout file content separately from the manifest version.
- **Skipped user-modified or untracked files (skill / pointer / sidebar / cards mod)**:
  - `patmat install` and `patmat uninstall` never overwrite or remove files that are untracked in `install-manifest.json` or whose checksum differs from the recorded digest. Inspect the reported path and reconcile manually, or back up and remove the conflicting entry before re-running `patmat install`.
- **Antigravity sandbox blocks terminal socket**:
  - Configure ordinary in-host MCP (`patmat mcp`) so Antigravity calls `patmat` over stdio MCP instead of waiting on a blocked sandbox socket.

### Layer 2: `version`

- **`version_changed` (newer / older / prerelease diff)**:
  - Non-blocking warning (exit `0`). `patmat doctor` compares installed host/CLI versions against its static Phase 1 tested-version baseline table. You can keep using the newer version; run `patmat selftest --client <name> --yes` if you want a live isolated verification.
- **`version_unverified` / `version_unknown`**:
  - Non-blocking warning (exit `0`). Matching a historical baseline version alone does not prove live round-trip on this machine, and untested CLIs (`kimi`, `gemini`) or previously blocked/deferred CLIs (`agy`, `claude`, `grok`) honestly report `unverified`.
- **`client_unsupported` (`dsh` ordinary spawn)**:
  - Plain pane-input delivery to `dsh` is permanently forbidden and ordinary `patmat spawn dsh` exits `12` (`client_unsupported`). Only isolated ACP selftest (`patmat selftest --client dsh`) is supported for `dsh` CLI.
- **Shim / binary / daemon version mismatch**:
  - Run `patmat daemon restart` after upgrading `patmat-rs`.

### Layer 3: `daemon`

- **`daemon_unavailable` (exit `4`)**:
  - Under `--no-start`, a stopped daemon is expected and non-fatal. `patmat daemon status` and `patmat daemon stop` only check passively (never start the daemon or create missing runtime/state directories; they still reject symlinks/non-directories with exit `4` and unsafe permissions with exit `9` / `auth_denied`). Run `patmat doctor` (active mode, without `--no-start`) to start the daemon on demand, then verify with `patmat daemon status --json` (or run `patmat daemon run` in the foreground for debugging).
  - If startup fails, check `~/.local/state/patmat/logs/daemon.log` (redacted 10-field diagnostics: `timestamp`, `direction`, `method`, `request_id`, `operation_id`, `host`, `stage`, `error_code`, `duration_ms`, `byte_count`) and verify both `~/.local/state/patmat/` and `/private/tmp/patmat-<uid>/` are owned by your user with mode `0700` and are not symlinks (with `/private/tmp/patmat-<uid>/patmatd.sock` at mode `0600`).
- **`protocol_mismatch` or `daemon_capability_unsupported` (exit `4` / `12`)**:
  - The resident daemon was started from an older build. Run `patmat daemon restart`.
- **`schema_too_new` / `store_corrupt` (exit `10`)**:
  - `schema_too_new`: The SQLite store was upgraded by a newer `patmat-rs`; upgrade `patmat-rs` rather than downgrading.
  - `store_corrupt`: Stop the daemon (`patmat daemon stop`), inspect pre-migration backups in `~/.local/state/patmat/backups/`, and restore a clean copy before restarting.
- **`delivery_unknown` records flagged**:
  - A past delivery could not be confirmed by the host. Do **not** blindly resend; inspect the request with `patmat result <ask_id>` and check the target pane first.

### Layer 4: `host`

- **`host_unavailable` (exit `4`)**:
  - Ensure `herdr` or the Herdr app (`hc`) is running and reachable on `PATH`.
  - Under `--no-start`, stopped host services are reported passively without launching them.
- **`hc` `peek` scrollback warnings vs. `truncated`**:
  - On `hc`, fast-path `peek` reads (`--lines <= 59`, adapter `<= 60`) read the visible screen only (`hc read <addr>`); larger requests (`--lines >= 60`) request scrollback (`hc read <addr> --lines <n>`) and fall back to the visible screen if scrollback times out or fails.
  - Check `warnings` for scrollback timeout/read-failure fallback, visible-screen line shortage (`returned < requested`), or `[hc] incomplete:`; `truncated=true` is reserved strictly for local line/byte truncation of the returned content.

### Layer 5: `identity`

- **`not_in_host` / `missing_pane` (exit `3`)**:
  - Ordinary commands (`me`, `who`, `card`, `ask`, `reply`, `tell`, `spawn`, `dismiss`) require running inside a `herdr` or Herdr app (`hc`) pane.
  - From an ordinary macOS terminal outside `herdr`/`hc`, use `patmat manage who|ask|result` instead (requires local Touch ID / password authentication).
  - If `HERDR_ENV=1` is set manually in a plain terminal without `HERDR_PANE_ID`, unset `HERDR_ENV` or start an actual `herdr` session.
- **`identity_unverified` / `identity_ambiguous` / `stale_instance` (exit `9`)**:
  - Run `patmat me` inside the pane to inspect the verified caller incarnation. If the CLI process restarted inside the same pane, re-post your card (`patmat card --name ... --role ... --doing ...`) or start a fresh pane.

### Layer 6: `login`

- **`login_status = "unknown"` (non-blocking warning, exit `0`)**:
  - `patmat doctor` never calls paid model APIs to probe login state. Verify login interactively in the CLI itself (for example `codex login status` or launching the CLI in a pane).

### Layer 7: `management`

- **Paired Desktop client fails with `auth_denied` / `credential_revoked` (exit `9`) or `tools/list -> []`**:
  - Confirm the Desktop app config invokes the canonical `patmat-rs` binary path printed by `patmat manage pair` (never the `~/.local/bin/patmat` Bash shim).
  - Standalone shell or CLI invocations sharing the same config file are intentionally denied (`fail-closed`).
  - If the Desktop app was updated or its credential was revoked, re-run `patmat manage pair <client-id> --app "<path>"` and restart the Desktop app.
  - See per-app runbooks: [Claude Desktop](desktop/claude.md), [Antigravity Desktop](desktop/antigravity.md), [Codex Desktop](desktop/codex.md), [DeepSeek Harness Desktop](desktop/deepseek.md).

---

## 2. Common Runtime & Delivery Errors

| Error Code | Exit | Recovery | What Happened & Next Step |
| :--- | :---: | :--- | :--- |
| `usage` / `invalid_argument` | `2` | `terminal` | Check syntax with `patmat <subcommand> --help`. Use `--` before values that start with `-` (e.g., `patmat who -- --literal`, `patmat spawn codex -- --model o3`). |
| `target_not_found` / `ambiguous_target` | `5` | `terminal` / `needs_user` | Run `patmat who` (or `patmat find <query>`) and address the peer by its exact full name or `instance_id`. |
| `blocked` / `input_not_empty` / `input_state_unknown` / `delivery_failed` | `6` | `needs_user` / `waitable` | The target pane is waiting on a confirmation prompt, has unsent draft text, or its input state could not be verified. On ANSI-stripped hosts (`hc`), plain-text placeholders remain `input_state=unknown`: `spawn --prompt` fails closed with exit `6` (`delivery_failed`, `retry_safe=true`, preserving the created child address and `operation_id`), whereas no-prompt `spawn` with preset `post_start_once` exits `0` and skips `post_start_once` (`after_start.state=failed`, `error_code=not_ready`). Inspect the pane and send an explicit `patmat ask <child>` once ready. |
| `delivery_unknown` | `7` | `waitable` | Delivery to the host could not be confirmed. Check `patmat result <ask_id>` and the target pane before deciding whether to resend. |
| `wait_timeout` | `8` | `waitable` | The peer has not replied yet; the ask remains open. Poll later with `patmat result <ask_id>` or `patmat result <ask_id> --wait 60`. |
| `auth_denied` | `9` | `needs_user` | Local Touch ID / password confirmation was canceled or Desktop provenance verification failed. Retry and approve the system prompt, or check pairing via `patmat manage connections`. |
| `store_failure` | `10` | `terminal` | Local SQLite persistence failed (e.g., after a host-acknowledged `spawn --prompt`, reported as `initial_prompt_unknown` with `retry_safe=false`). Do **not** auto-resend; inspect preserved `ask_id`/`child` via `patmat result <ask_id> --wait 60`. |
| `child_working` | `11` | `waitable` | `patmat dismiss` refuses to close a sub-agent with open work (or a transiently masked `hc` child) by default. Wait for it to finish, or pass `--force` only when intentionally discarding active work (`--force` still refuses with `identity_unverified`, exit `9`, if live incarnation cannot be verified). |
| `already_answered` | `11` | `terminal` | That `ask_id` already has a recorded reply. Read it with `patmat result <ask_id>`. |
| `client_unsupported` | `12` | `terminal` | Ordinary `spawn dsh` remains disabled in Phase 2 (plain pane-input delivery to `dsh` is permanently forbidden). Use a supported client or `patmat selftest --client dsh`. |
| `no_reply` / `empty_reply` | `14` | `waitable` / `terminal` | `patmat result <ask_id> --body-only` found no reply yet (`no_reply`) or an empty reply body (`empty_reply`). Run `patmat result <ask_id>` for full status. |
| `interrupted` | `14` | `terminal` | The managed sub-agent turn was interrupted (via `patmat stop`) before replying (`retry_safe=false`). Run `patmat result <ask_id>` or `patmat result --child <name> --turn <N>` for status, or send a new `patmat ask <child>` to start the next turn. |

---

## 3. Configuration (`config.toml`), Presets & Retention

- **Invalid `~/.config/patmat/config.toml`**:
  - Run `patmat presets --validate` (or `patmat presets --validate --json`) to see exact line/column diagnostics.
  - `patmat` never overwrites or mutates `config.toml` when validation fails.
  - If `[retention]` contains invalid values, daemon startup logs a redacted warning and falls back to default windows (7 / 7 / 30 / 30 / 90 days, 2 migration backups). See [Privacy, Data Retention, and Cost Boundaries](privacy-and-retention.md#3-configurable-history-retention-retention).

---

## 4. Uninstall & `--purge-data` Issues

- **`patmat uninstall --purge-data` refuses while the daemon is running or with unsupported env overrides (`install_failed`, exit `1`)**:
  - `--purge-data` checks `daemon.lock` before deleting any files so a live daemon cannot race with personal-data deletion, and fails closed (`install_failed`, exit `1`, conflict `install_state_dir/unsupported_env_override`) on any non-empty `PATMAT_INSTALL_STATE_DIR`: compiled production builds reject any non-empty `PATMAT_INSTALL_STATE_DIR` even when `PATMAT_TEST_MODE=1` is set (only `test-support` builds with `PATMAT_TEST_MODE=1` honor it), and the unbuilt `scripts/patmat uninstall --purge-data --dry-run` preview likewise fails closed outside `PATMAT_TEST_MODE=1` (normal `install --dry-run` ignores the override). Unset `PATMAT_INSTALL_STATE_DIR` if set, then run:
    ```bash
    patmat daemon stop
    patmat uninstall --purge-data
    ```
- **Previewing before deleting**:
  - Run `patmat uninstall --dry-run` or `patmat uninstall --purge-data --dry-run` first. Both are strictly zero-write and list retained items under `Left in place:`: non-purge `uninstall --dry-run` lists `active_management_pairings` (alongside config, long-term cards, history/logs, and the repository checkout), whereas `--purge-data --dry-run` includes an external `desktop_app_configs` reminder in compiled `patmat-rs` whenever active pairings exist or pairing authorization cannot be fully verified (and in unbuilt basic preview whenever DB, WAL, `credentials/`, related state symlinks, or an uninspectable state directory are detected).
- **Symlinked `~/.config/patmat` or `~/.local/state/patmat`**:
  - `--purge-data` unlinks only the symlink and preserves your external dotfiles target directory (both compiled and unbuilt `--purge-data --dry-run` previews explicitly report symlink-only unlinking with external target preservation).

---

## 5. CLI Help, `--` Separator & Stdin Bodies

- Every command and subcommand supports `--help` and `-h` without waking the daemon, blocking on stdin, or prompting for Touch ID:
  - `patmat help` / `patmat --help`
  - `patmat <subcommand> --help` (e.g., `patmat ask --help`, `patmat spawn --help`, `patmat uninstall --help`)
  - `patmat manage <subcommand> --help` (e.g., `patmat manage ask --help`, `patmat manage pair --help`)
  - `patmat daemon <subcommand> --help`
- Use `--` to end option parsing before positional values starting with `-`, or to forward extra CLI flags to `patmat spawn <kind> [options] -- <extra cli args...>`.
- Pass multiline or untrusted message bodies safely via non-TTY stdin using a single-quoted heredoc (`<<'EOF'`):
  ```bash
  patmat ask <target> <<'EOF'
  Goal: Review the diff in crates/patmat/src/install/
  Context: Checking uninstall --purge-data safety
  Boundary: Read-only review; do not edit files
  Return: List any edge cases with file paths
  EOF
  ```

## Related Docs

- [Privacy, Data Retention, and Cost Boundaries](privacy-and-retention.md)
- [Claude Desktop Setup & Security](desktop/claude.md)
- [Antigravity Desktop Setup & Security](desktop/antigravity.md)
- [Codex Desktop Setup & Security](desktop/codex.md)
- [DeepSeek Harness Desktop Setup & Security](desktop/deepseek.md)
