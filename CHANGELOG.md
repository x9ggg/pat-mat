# Changelog

All notable changes to pat&mat are documented in this file.

## [Unreleased]

## [0.2.0] - 2026-12-21

### Added
- **Native Rust Daemon & Per-User Resident Service (`patmat-rs`)**: Single-instance per-user daemon with durable SQLite state (schema migrations `0001`–`0006`), per-target serialized delivery queue, compatible peer batching, input/draft protection, offline execution & persistence, `delivery_unknown` isolation with 3-mode `resolve_delivery`, and OS-native login autostart management (`launchd` on macOS, `systemd --user` on Linux, per-user Startup folder on Windows).
- **Multi-Entry Global Management (13 Operations)**: Full 13-op cross-session management (`list_agents`, `peek_agent`, `send_message`, `ask_agent`, `start_agent`, `interrupt_agent`, `answer_dialog`, `rename_agent`, `close_agent`, `get_result`, `list_tasks`, `cancel_task`, `resolve_delivery`) across Desktop MCP entries (`Antigravity`, `Codex` Codex view, `DeepSeek Harness`, `Claude Desktop`) and explicit CLI management sessions (`patmat manage ...`, with 15-minute PTY-bound sessions and per-client pairing upgrades from legacy 3-tool mode).
- **Five Execution CLI Integrations & Formal `dsh` ACP Continuity**: Automatic turn-result collection and evidence matching across `codex`, `agy`, `claude`, `grok`, and `dsh`, plus detached `dsh-bridge` ACP execution that survives manual `daemon stop` and crash-restart without duplicate turns or session impersonation.
- **Four-Target Prebuilt Release Distribution & Installers**: Native release bundles and 6-point pre-swap verification (`version`, `architecture`, `launcher`, `manifest`, `permissions`, `integrity`) for `macos-arm64`, `linux-x64`, `linux-arm64`, and `windows-x64`, one-command `install.sh` and `install.ps1` (preserving `--from-source` and `PATMAT_REF`), selective 4-desktop setup, active-work uninstall pause, reinstall queue-resume gate (`queue-resume-gate.json`), and explicit `--purge-data`.
- **Guided Project Pre-Authorization**: Step 4 guided pre-authorization and cross-CLI warm-up workflow in `SETUP.md`.

### Changed
- `patmat spawn codex` automatically passes `-c check_for_update_on_startup=false` (before caller-supplied args) so spawned Codex sub-agents do not stall on the interactive update menu.
- Clarified self-contained Markdown `ask` / `reply` structure in `SKILL.md` and `patmat mcp` tool schemas, and unified `patmat ask` reply hints to support both the MCP `reply` tool and the CLI command.
- Broadened `SKILL.md` and `patmat pointer` trigger wording so mentioning `patmat` or asking to initialize/pre-authorize it reliably activates the skill.

### Security & Reliability
- Zero-persistence privacy wall: terminal screens, unsent drafts, dialog text, and one-shot `prompt_id` answers stay strictly RAM-only and never enter SQLite, WAL, SHM, logs, backups, or uninstall previews.
- Hardened cross-platform caller verification and local OS privilege boundaries: macOS `LocalAuthentication` & code-signature chains, Linux `SO_PEERCRED` / `/proc` & Polkit/PAM, Windows explicit `TokenUser` owner-only SDDL/DACL, no-reparse-point fail-closed checks, non-inheritable detached daemon stdio handles, and Named Pipe same-handle `ERROR_OPERATION_ABORTED` re-arming.
- Restricted-client private file relay strictly isolated to ordinary peer/parent-child traffic with zero escalation to management operations.
- Fail-closed negative resume-gate cutoff defense, shutdown mutation draining, HTTP capacity isolation, and atomic restart `daemon.lock` handoff.

## [0.1.0] - 2026-11-30

### Added
- Cross-project, cross-CLI agent collaboration on `herdr` and the Herdr app (`hc` / `herdr-core`): `who`, `card`, `ask`, `reply`, `tell`, `spawn`, and `dismiss`.
- Built-in stdio MCP server (`patmat mcp`) with Codex `x-codex-turn-metadata` thread-to-pane resolution, `who` `json` support, and optional `PATMAT_MCP_LOG` file logging.
- Herdr app floating cards window mod (`mods/patmat/main.js`, `mods/patmat/mod.json`).
- One-command installer (`install.sh`, supporting `PATMAT_HOME`, `PATMAT_REPO`, and `PATMAT_REF`), `patmat install`, `patmat uninstall`, `patmat doctor`, `patmat pointer`, and `patmat version` (`--version`).
- Bash 3.2 automated test suite (`tests/`) and macOS GitHub Actions CI (`bash -n`, `jq`, `shellcheck`, and test suite).

### Security & Reliability
- Exclude Herdr app terminals that exited back to an interactive shell from roster, message delivery, and the cards window so messages are never pasted into plain shells.
- Enforce a supported coding-agent CLI allowlist in `patmat spawn` to prevent arbitrary command execution via MCP in `hc` mode.
- Eliminate `eval` from `cmd_mcp` using NUL-delimited argv parsing, guard malformed JSON/params/`_meta`, and avoid `SIGPIPE` + `pipefail` false errors on non-stdin tools.
- Preserve H1 headings when updating `## pat&mat` card pointers and preserve symlinks / rule order when updating CLI configuration files.
