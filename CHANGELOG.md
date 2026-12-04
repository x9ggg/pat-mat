# Changelog

All notable changes to pat&mat are documented in this file.

## [Unreleased]

### Added
- Guided project pre-authorization and cross-CLI warm-up workflow in `SETUP.md` (step 4), triggered when setting up, initializing, or pre-authorizing `pat&mat`.

### Changed
- `patmat spawn codex` automatically passes `-c check_for_update_on_startup=false` (before caller-supplied args) so spawned Codex sub-agents do not stall on the interactive update menu.
- Clarified self-contained Markdown `ask` / `reply` structure in `SKILL.md` and `patmat mcp` tool schemas, and unified `patmat ask` reply hints to support both the MCP `reply` tool and the CLI command.
- Broadened `SKILL.md` and `patmat pointer` trigger wording so mentioning `patmat` or asking to initialize/pre-authorize it reliably activates the skill.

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
