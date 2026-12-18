# pat&mat

English | [简体中文](README.zh-CN.md)

pat&mat is a skill and local collaboration runtime that lets coding agents collaborate across projects and CLI tools in [herdr](https://github.com/herdrdev/herdr), an open-source terminal workspace manager, and in the [Herdr app](https://herdr.dev), its desktop app, whose terminals use herdr-core (`hc`). It also provides explicit cross-session local management entry points (CLI and Desktop MCP) backed by a shared per-user resident Rust daemon (`patmat-rs`).

## What it does

- Connect agents across panes and sessions so they can ask questions, send work, or hand off tasks, with persistent request IDs (`ask_id` / task IDs), durable per-target FIFO queuing, input protection, unified auto-result collection across 5 CLIs (`agy`, `codex`, `dsh`, `claude`, `grok`), and explicit `reply` precedence.
- Start independent Main Agents (`start_agent` / `patmat manage start`) or parent-managed sub-agents (`spawn` / `dismiss`), including formal ACP-only `dsh` execution, with default protection against interrupting or closing active work.
- Show each agent’s name, role, and current task in the herdr sidebar, or in a floating cards window in the Herdr app.
- Coordinate live agents from an explicit management CLI (`patmat manage`) or paired Desktop apps (`patmat-manage`) across `herdr` and `hc` without borrowing any terminal pane’s agent identity.
- Coordinate agents in plain language, without learning commands.

The skill documentation and `patmat` output are in English. Your agent relays them in your language and writes card details and messages in your language.

## Install & Distribution (3 OSes / 4 Targets)

pat&mat targets **4 release platforms** across 3 operating systems, each with an OS-native per-user service/login auto-start mechanism and single-instance daemon lifecycle:

| Target | Triple | Installer | Launcher & Binary | Per-User Login Service |
| :--- | :--- | :--- | :--- | :--- |
| **`macos-arm64`** | `aarch64-apple-darwin` | `install.sh` | `scripts/patmat` + `bin/patmat-rs` | `launchd` (`~/Library/LaunchAgents/com.patmat.daemon.plist`) |
| **`linux-x64`** | `x86_64-unknown-linux-gnu` | `install.sh` | `scripts/patmat` + `bin/patmat-rs` | `systemd --user` (`~/.config/systemd/user/patmatd.service`) |
| **`linux-arm64`** | `aarch64-unknown-linux-gnu` | `install.sh` | `scripts/patmat` + `bin/patmat-rs` | `systemd --user` (`~/.config/systemd/user/patmatd.service`) |
| **`windows-x64`** | `x86_64-pc-windows-msvc` | `install.ps1` | `bin\patmat.cmd` + `bin\patmat-rs.exe` | Startup folder `patmat-daemon.cmd` (ownership-tagged; non-admin install without default symlink dependency) |

> **Platform verification note**: See [Support & Verification Scope](#support--verification-scope) below — `linux-x64`, `linux-arm64`, and `windows-x64` native platform builds/runtime behaviors remain **`UNVERIFIED`** until executed on native hosts/CI runners.

### Prerequisites

- **Terminal host**: [herdr](https://github.com/herdrdev/herdr) and/or the [Herdr app](https://herdr.dev) (`hc`) for live agent collaboration. On Windows, basic installation can complete without a host installed (emitting a `host_missing` warning while leaving collaboration unverified until a host is present).
- **Runtime tools**: `curl` (or PowerShell on Windows), `jq` (for Unix shell helpers/JSON inspection), and at least one supported coding agent CLI (`codex`, `claude`, `grok`, `agy`, `dsh`, etc.).
- **Source-build prerequisites** *(only needed when using `--from-source` / `-FromSource` or `PATMAT_REF`, unless `PATMAT_BIN` points to an existing executable)*:
  - `git` and **Rust `1.85+`** (MSRV `1.85`, Cargo; via `https://rustup.rs`)
  - On macOS: **Xcode Command Line Tools** (`/usr/bin/clang` and `/usr/bin/ar`, via `xcode-select --install`, required to compile `macos_auth.m`)

### Install, Upgrade & Service Lifecycle

1. **macOS (`macos-arm64`) / Linux (`linux-x64`, `linux-arm64`)**:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.sh | bash
   ```

   **Windows (`windows-x64`, PowerShell)**:

   ```powershell
   irm https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.ps1 | iex
   ```

   By default, installers fetch the matching-platform **prebuilt release bundle** and perform **6-point pre-swap verification** (`version`, `architecture`, `launcher`, `manifest`, `permissions`, and `SHA256SUMS` integrity) before replacing any existing installation. Useful flags:
   - `--dry-run` / `-DryRun` (with optional `--json` / `-Json`): zero-write, zero-download preview.
   - `--from-source` / `-FromSource` (with `PATMAT_REF=<tag|branch|commit>`): build `patmat-rs` from source with a pre-upgrade dependency preflight so an existing installation is never left broken.
   - `--no-login-autostart` / `-NoLoginAutostart`: keep on-demand daemon startup without enabling login auto-start.
   - `--desktop <client-id>` / `-Desktop <client-id>`: selectively plan/configure supported Desktop management clients.
   - `--pause-old-queue` / `-PauseOldQueue`: arm the pre-reinstall queue pause gate.

   Re-running the installer upgrades binaries and installer-owned hooks while preserving `~/.config/patmat/config.toml` (`%APPDATA%\patmat\config.toml` on Windows), saved `long_term_cards`, SQLite history, active pairings, and any user-modified files recorded in `install-manifest.json`.

2. **Passive vs. wake daemon controls**:
   - `patmat daemon status` and `patmat doctor --no-start` are strictly **passive / zero-wake** (they never start the daemon or write runtime directories when absent).
   - `patmat daemon stop` pauses scheduling and suppresses service-manager relaunch within the same OS login session (without killing independent agents); active commands, `patmat daemon start`, or a new OS login session resume normal startup.

3. Run `herdr` or open the Herdr app, then start or restart your agent in a pane. It will post a card when it receives a task. In an app terminal, start Codex by hand with `codex --no-daemon`; the app launcher and `patmat spawn` already do this.
4. If setup reports unfinished steps, you use another CLI, a custom sidebar, or a sandbox, or you want to pre-authorize and warm up CLIs for a project up front (directory trust, first-time MCP approvals), tell your agent **“Set up pat&mat”** or **“Pre-authorize pat&mat for this project.”** It uses the [pat-mat skill](SKILL.md) and `patmat doctor`.

## First use

1. In herdr or the Herdr app, open two panes and start a configured agent in each project directory. Give each agent a task so it posts a card.
2. In one agent’s conversation, say: **“Ask [the other agent’s name] what project it is working on.”** Use the name shown in the sidebar or the cards window.
3. Watch the message arrive in the other pane. Its reply returns to the first conversation. If an agent needs confirmation, respond in its pane.

The sidebar, or the floating cards window in the Herdr app, shows each agent’s name, role, and current task. Open or reopen the window from the command palette with **pat&mat cards**; click a card to focus its pane or peek at a sub-agent. herdr and the Herdr app keep separate sets of agents; ordinary agents collaborate within one of them. The name is a label for you, at most 12 columns wide (about 6 CJK characters or 12 Latin letters); the full name is the address agents use to contact each other.

You can also say:

- **“Which agents are online?”**
- **“Pre-authorize pat&mat for this project.”**
- **“Have Codex fix this bug.”**
- **“Ask Grok to review this diff.”**

## MCP & Management Entry

### Ordinary in-host MCP (`patmat mcp`)

`patmat mcp` runs the native Rust stdio MCP server exposing **16 ordinary tools** inside `herdr` or the Herdr app (`hc`):

- `me`, `who`, `card`, `ask`, `reply`, `get_result`, `tell`, `cancel_task`, `spawn`, `steer`, `stop`, `dismiss`, `peek`, `answer`, `doctor`, `list_presets`

It is designed for CLIs whose sandbox blocks the `patmat` command or CLIs without skills. Outside `herdr` and the Herdr app, `patmat mcp` **fails closed with 0 tools** (`tools/list -> []`) and rejects tool calls. The installer registers it automatically for Codex; `patmat help` shows the commands to register other CLIs.

Antigravity asks for authorization the first time each MCP tool is called; you can choose to save it long-term. Its terminal sandbox blocks the socket: in herdr the command fails immediately and can be rerun outside the sandbox; in the Herdr app each command waits 15 seconds before failing. MCP avoids that wait.

When direct IPC is blocked by a restricted host sandbox and the host explicitly permits private file relay (`[relay]` in `config.toml`, disabled by default), ordinary peer and parent-child collaboration may fall back to the signed private relay; management operations are **strictly forbidden** over relay and always fail closed (`not_authorized`).

### Management Entry (CLI & Desktop MCP)

Management entry points let you inspect, start, coordinate, and recover live agents across both `herdr` and `hc` sessions with management sender identity (`from.type == "management"`, `pane_id=null`, `session_id=null`) without borrowing any pane’s agent identity:

- **Explicit Management CLI (`patmat manage`)**:
  - Exposes all **13 full management operations**: `who`, `peek`, `ask`, `send`, `start`, `interrupt`, `answer`, `rename`, `close`, `tasks`, `result`, `cancel`, and `resolve-delivery` — plus pairing and lifecycle commands `pair`, `upgrade`, `connections`, `revoke`, `session`, and `desktop-plan`.
  - Works from a plain terminal or inside `herdr` / `hc`. Requires **OS-native local user authentication** (macOS Touch ID / password via `LocalAuthentication`; Linux Polkit / PAM; Windows CredUI / Windows Hello — native Linux and Windows auth paths remain `UNVERIFIED` until native platform testing) per operation or via a caller-instance-bound 15-minute idle CLI session (`patmat manage session`). Sensitive pairing operations (`pair`, `upgrade`, `revoke`) always require independent local authentication; canceling authentication fails closed (exit `9`, `auth_denied`) with zero side effects.
- **Desktop Management MCP Server (`patmat-manage`)**:
  - Separate stdio entry (`<verified-patmat-rs> mcp --manage --client <client-id>`): legacy/basic pairings (`legacy_basic`) keep strictly **3 read/discovery/Q&A tools**: `list_agents`, `ask_agent`, and `get_result` (zero file-write, shell-execution, `start_agent`, `close_agent`, or control tools until upgraded per client).
  - **Per-client full-scope upgrade**: upgrading an individual paired desktop client via `patmat manage upgrade <client-id>` (or pairing explicitly with `--scope full`) unlocks all **13 full management tools** strictly for that upgraded client: `list_agents`, `peek_agent`, `ask_agent`, `send_message`, `start_agent`, `interrupt_agent`, `answer_dialog`, `rename_agent`, `close_agent`, `list_tasks`, `get_result`, `cancel_task`, and `resolve_delivery`. Existing legacy pairings are **never** silently upgraded, and upgrading one client never unlocks another.
  - Pairing via `patmat manage pair <client-id> --app "<path>"` verifies desktop application identity/provenance, stores credentials only in a private `0600` daemon state file (never in Desktop config files), and points Desktop MCP configs directly to the daemon’s **verified canonical `patmat-rs` binary path**.
  - **Config isolation rules**: Claude Desktop uses dedicated config backup + merge; Antigravity Desktop and Codex Desktop share config files with terminal CLIs and require proven shared-CLI isolation before automatic merge (currently supported only on macOS; Linux and Windows fail closed with `BlockedNeedsIsolationProof` and leave shared configs untouched); DeepSeek Harness Desktop is configured via in-app Connectors guidance only.
  - **Desktop Pairing Security Disclosures** *(review before pairing or upgrading)*:
    - **Claude Desktop (`claude-desktop`)**: Artifact Apps granted `full-access` share the same `Contents/Helpers/disclaimer` launch helper provenance chain as MCP. Do not grant `full-access` to untrusted Artifacts while `claude-desktop` is paired.
    - **DeepSeek Harness Desktop (`deepseek-desktop`)**: Connectors MCP and the built-in `bash` tool share `dsh-desktop-host`; in-place `bash -> execve` process replacement (`exec <patmat-rs> ...`) cannot be distinguished by parent-PID ancestry alone. In Phase 3, ambiguous-origin clients require independent local human confirmation on sensitive management operations; restrict untrusted automated `bash` execution while paired, and run `patmat manage revoke deepseek-desktop` when unused.
  - Setup runbooks: [Claude Desktop](docs/desktop/claude.md), [Antigravity Desktop](docs/desktop/antigravity.md), [Codex Desktop](docs/desktop/codex.md), and [DeepSeek Harness Desktop](docs/desktop/deepseek.md).

## `dsh` (DeepSeek CLI) Formal ACP Execution & Cross-Daemon Recovery

In Phase 3, `dsh` (`--profile acp`) is promoted from the Phase 1/2 selftest-only boundary to **formal ACP-only execution** across both `herdr` and `hc`:

- **Dual-role ACP-only execution**: Supports both independent Main Agents (`patmat manage start --kind dsh` / `start_agent`) and parent-managed Sub-Agents (`patmat spawn dsh`), covering identity, `send_message` / `ask_agent` / `ask` / explicit `reply`, `rename_agent`, `steer` (in `awaiting_reply`), `peek` + authorized `answer` over ACP JSON-RPC (zero auto-approval), `interrupt_agent` / `stop` via ACP `session/cancel`, auto-result collection (`dsh_acp_events`), and verified `close_agent` / `dismiss` cleanup.
- **Hard isolation invariants**: Plain pane-input text/key injection to `dsh` remains **permanently forbidden** (`pane_writes == 0`). Unmanaged raw `dsh` panes remain excluded from ordinary rosters and fail closed (`client_unsupported`, exit `12`). Each formal `dsh` instance uses a private `0700` isolated `dsh-homes/dh-*` directory (leaving `$HOME/.dsh` untouched). DeepSeek Harness Desktop (`deepseek-desktop`) remains paired and verified completely independently of `dsh` CLI.
- **Cross-daemon identity & recovery conditions**: A detached `patmat-rs dsh-bridge` process holds `dsh` stdio across manual `patmat daemon stop`, daemon restarts, crashes, and upgrades (persisting strictly redacted `0600` handles in `exec-handles/*.json` with zero prompts, bodies, or credentials). On daemon startup, reattach succeeds **only** when all continuity checks pass:
  1. Live OS process identity (`exec_pid` + start time and `wrapper_pid` + start time) matches the persisted descriptor.
  2. Private `0600` non-symlink same-owner bridge socket passes safety verification and live `probe`.
  3. Monotonic daemon generation fencing (`new_daemon_generation > last_daemon_generation`) holds.
  4. SQLite `instances` binding, live `herdr`/`hc` host terminal identity, `acp_session_id`, and active turn/request identity all match.
- Verified reattach immediately collects detached completions (`CompletedWhileDetached`) and surfaces pending approvals (`BlockedWhileDetached`). Any mismatch or dead process emits an explicit `ContinuityGap` (`allow_silent_redispatch = false`) — **never** spawning a new session to impersonate the original one, never silently re-dispatching, and never terminating an unrelated replacement PID.
- *Verification status*: Deterministic sandbox/fixture verification passes (`dsh_acp_integration`, `grok_dsh_acp_integration`); **live paid `dsh 0.2.2-rc.5` API turns and real-host `herdr`/`hc` restart continuity remain `UNVERIFIED`** (see [Issue #45 Verification Report](docs/verification/issue-45-grok-dsh-acp.md)).

## Delivery Queue, Pause Gate & `delivery_unknown` Recovery

- **Per-target FIFO queue & input protection**: Messages to a busy target queue durably per target in SQLite (`delivery_queue`) and wait until the target is idle with clean input (protecting unsent drafts, interactive dialogs, and working turns — including generation-scoped deferred notifications in schema v6 `notification_jobs`).
- **Uninstall / reinstall pause gate & explicit `resume-queue`**:
  - Default `patmat uninstall` inspects active (`running`, `queued`, `delivery_unknown`) work and pauses (`--wait` or `--continue-with-active-work`), preserving all personal data and arming `queue-resume-gate.json` with independent `max_paused_queue_seq` and `max_paused_notification_seq` cutoffs (`Some(0)` when confirmed empty allows new post-reinstall work without manual confirmation; `Some(N)` holds pre-uninstall items `seq <= N` while allowing new items `seq > N` on unblocked targets; legacy/incomplete `None` or unreadable gate files fail closed and hold all queued/pending items).
  - After reinstall (or `install --pause-old-queue`), paused pre-uninstall work never auto-dispatches even with login auto-start enabled. Inspect paused items with `patmat daemon resume-queue --dry-run` and explicitly resume eligible confirmed-unsent items with `patmat daemon resume-queue --confirm` (ended targets and revoked management clients stay excluded).
- **`delivery_unknown` isolation & human resolution**:
  - If a send receipt is lost mid-flight (such as a crash or disconnect during delivery), the item enters `delivery_unknown` and pauses **only that target** so follow-up items never overtake or double-send. Confirming `patmat daemon resume-queue --confirm` **never** clears or unpauses a `delivery_unknown` target.
  - The daemon attempts read-only automatic verification first where reliable evidence exists. Unresolved `delivery_unknown` items require explicit human resolution via `patmat manage resolve-delivery` (or MCP `resolve_delivery`) using one of three modes:
    - `confirm_received`: acknowledge the target received the prompt and resume follow-up work.
    - `abandon`: close the uncertain item without re-sending and unpause the target.
    - `redispatch`: requires explicit confirmation that the target did not receive the prompt; allocates a distinct linked task ID ordered before queued follow-ups without fabricating a host receipt.

## Support & Verification Scope

`patmat doctor --no-start` passively compares local host and CLI versions against a static tested-version baseline table. A version change emits a non-blocking notice so you can still choose to continue; matching a historical baseline version alone does not prove live round-trip compatibility on your machine.

### Current Phase 3 Verification Boundaries (Verified Locally vs. `UNVERIFIED`)

Per Phase 3 acceptance rules, deterministic/sandbox checks on one OS or historical Phase 1/2 runs **never** substitute for native target execution, clean OS-account installs, live Desktop GUIs, or paid live CLI turns:

- **Locally verified on `macos-arm64` host (offline / deterministic / sandbox)**:
  - Rust workspace checks (including MSRV `1.85.0` and Clippy on `macos-arm64`), cross-platform pure-logic unit/integration suites (`macos_arm64_release_integration`, `linux_platform_integration`, `windows_platform_integration`), 6 management entry surfaces × 13 operations (`phase3_multi_entry_acceptance`), 5-CLI real-schema auto-result parsers & `dsh-bridge` ACP reattach fixtures, queue-gate/`delivery_unknown` recovery suites, and zero-persistence canary scans.
  - Detailed per-track reports: [#45 Grok & `dsh` ACP](docs/verification/issue-45-grok-dsh-acp.md), [#49 macOS arm64](docs/verification/issue-49-macos-arm64.md), [#50 Linux x64/arm64](docs/verification/issue-50-linux-x64-arm64.md), [#51 Windows x64](docs/verification/issue-51-windows-x64.md), [#52 Multi-Entry & 5 CLIs](docs/verification/issue-52-multi-entry-five-cli.md), and the [Phase 3 Master Acceptance Report (#53)](docs/verification/issue-53-phase3-acceptance.md) *(note: `#53` currently preserves historical pre-remediation `9c6c2c3` evidence; final post-remediation same-candidate artifact & full-suite evidence will be appended in `#53` after final candidate freeze)*.
- **Explicitly `UNVERIFIED` (pending native platforms, clean OS accounts, live GUIs, and user-authorized live CLIs)**:
  - **`linux-x64` (`ubuntu-24.04`) & `linux-arm64` (`ubuntu-24.04-arm`)**: native compilation, native Rust/Bash test runs, real `systemd --user` boot/re-login/manual-stop lifecycle, real `SO_PEERCRED`/`/proc` & Polkit/PAM authentication, and isolated OS-account release-bundle install/upgrade/uninstall (`linux-x64` and `linux-arm64` never substitute for each other).
  - **`windows-x64` (`windows-latest` & native Windows host)**: native `x86_64-pc-windows-msvc` compilation, Windows `cargo clippy -- -D warnings`, PowerShell `install.ps1` / `package-windows-bundle.ps1`, NTFS handle identity & fail-closed DACL, HKCU `Run`, Win32 Named Pipe / TCP disconnect, CredUI / Windows Hello modal, Session 0 denial, Windows Terminal/PowerShell/`cmd.exe` caller binding, and **non-admin / non-Developer-Mode** user installation without symlink privileges.
  - **Clean `macos-arm64` OS user account / VM**: production release installation via GitHub Releases, real Apple `launchd` logout/login reload, and real Touch ID `LocalAuthentication` verification on the final Phase 3 candidate.
  - **Live interactive Desktop GUIs (all 4 clients)**: live GUI execution of all 13 Phase 3 tools, per-app `manage upgrade`, and `manage revoke` across real `Claude Desktop`, `Antigravity Desktop`, `Codex Desktop` (**Codex view only** — ChatGPT Work is out of scope and never substitutes), and `DeepSeek Harness Desktop`.
  - **Paid live LLM turns (all 5 execution CLIs + `kimi`)**: real paid live Phase 3 turns across `agy`, `codex`, `dsh` (including live `dsh 0.2.2-rc.5` real-host `herdr`/`hc` restart continuity), `claude`, `grok` (including `#14` environment/billing/quota gaps), and live `kimi` CLI.

---

### Historical Verification Baselines (Phase 1 & Phase 2 — Archive Only)

> The Phase 2 and Phase 1 subsections below are preserved strictly as historical release/acceptance provenance. They describe earlier scope (for example, Phase 1/2 disabled ordinary `spawn dsh` and exposed 3 Desktop MCP tools) and **do not** reflect current Phase 3 capabilities or substitute for Phase 3 verification.

#### Historical Phase 2 Integration Candidate & Acceptance Ledger (`#34`)

- **Recorded Phase 2 baseline code candidate (`622c4af` on `phase2-integration`; `main` untouched at `938b06b`, frozen spec/ADR/schema baseline `20e05b0`)**:
  - Covers `#21`–`#33` (`schema_version = 2`, 15 ordinary in-host MCP tools with non-blocking async `spawn`/waits, 3 management MCP tools, 0 ordinary tools outside host, configurable `[retention]`, install `--dry-run`/ownership protection, managed sub-agent turns, `peek`/`steer`/`stop`/`answer`, and strict zero screen/answer persistence).
  - **Recorded on `622c4af`** (see `#34` ledger for exact binary SHA-256 and per-module provenance): offline static/MSRV `1.85.0`/test suite (`605` unique Rust tests / `964` executions + `76` Bash cases, `0` failed) and isolated live `codex 0.177.3 × {herdr 0.9.5, hc 0.1.23}` workflows with `0`-hit canary zero-persistence scans. Post-audit hardening on `phase2-integration` is tracked incrementally in `#34` without overwriting `622c4af` historical provenance.
  - **Explicit Phase 2 boundaries & non-substitutions**:
    - **`kimi` (`#25`)**: `offline-verified` (`kimi_adapter_integration` `5/5`), live CLI **`UNVERIFIED`** (`kimi`/`kimi-code`/`kimi-cli` absent on host).
    - **Independent OS account / VM release-artifact acceptance (`#34` AC1)**: **`PENDING_USER_ENV`** (must run outside the primary user account using the checklist in `#34` §8.2).
    - **`claude`, `grok`, `agy` live Phase 2 CLIs**: **`DEFERRED BY USER`** (`codex 0.177.3` was the designated `#34` live target); ordinary `spawn dsh` stayed disabled (exit `12`) in Phase 2.
    - **`Herdr.app 0.1.21` GUI visual re-render**: intentionally undisturbed during automated acceptance (`mods/patmat/main.js` syntax/contracts and live `patmat.*` token projections verified).
- Full Phase 2 provenance, binary SHA-256 hashes, live observations vs. inferences, and the `PENDING_USER_ENV` release checklist are maintained in the [Phase 2 Acceptance Ledger (#34)](docs/verification/issue-34-phase2-acceptance.md).

#### Historical Phase 1 Baseline & Accepted Candidate (`8dd8ab2`)

- **Static tested baselines checked by `patmat doctor`**:
  - Hosts: `herdr 0.9.5`, `hc 0.1.23` (`herdr-core` backend), `Herdr.app 0.1.21` GUI *(legacy pre-daemon README baseline was `herdr 0.9.5` and `Herdr app 0.1.18` / `herdr-core 0.1.22`)*.
  - CLIs with Phase 1 live functional pass: `codex 0.177.3` (ordinary CLI + isolated selftest S1–S4 on `herdr` and `hc`), `dsh 0.2.2-rc.5` (`dsh_acp` controlled ACP selftest only in Phase 1).
- **Historical Phase 1 locked code candidate (`8dd8ab2`, release binary SHA-256 `ce36070e…`) live verification scope**:
  - **R2 security & reliability hardening closed on `8dd8ab2`**: `S1` credential dir-FD `*at` recovery & `PreparedCredentialRemoval` checks (`Cargo.lock` `+1` line `patmat-store -> "libc"`), `S2`/`P5` isolated `dsh` dir permissions & dual-layer fail-closed `hc` cleanup, `S3` Store mutex self-deadlock & SQLite error-swallowing elimination, `S4` bounded `known_dsh_instances` (`4096`) with atomic RAII reservation, `S5`/`P4` `test-support` commit-fault gating, live `hc 0.1.23` `hc get` PID backfill, independent dual-axis `/code-review` APPROVE (`0` MUST-FIX, `0` SHOULD-FIX), and 9/9 offline CI gates (`361` unique Rust tests + `64` Bash tests, `0` retries). `P3` (`doctor --no-start` `prod_runtime_isolated`) was adjudicated `DEFER` and kept intact.
  - **Passed live from scratch on `8dd8ab2`**: `codex 0.177.3` dual-host S1–S4 selftest (`8/8`), `dsh 0.2.2-rc.5` ACP dual-host zero-auth probe + S1–S4 (`8/8`, zero pane-input) + isolated `hc` mid-launch cleanup + `hc` status-unavailable fail-closed refusal (`0` `kill`/`rm`/`stop`), dual-host `spawn`/`dismiss`, explicit Management CLI (Phase 1 subset + Touch ID cancel negative), passive `doctor --no-start` (cold `36` / warm `41` checks), `Herdr.app 0.1.21` native smoke test, and all **4 Desktop clients × 2 hosts (`8/8` live GUI, Phase 1 3-tool scope)**:
    - Claude Desktop `19.9903.1` (`claude-desktop`, policy v2 `disclaimer`, offline late reply + reconnect, live F7 credential rotation, and live real Touch ID `patmat manage revoke` + re-pair recovery)
    - Antigravity Desktop `2.41.1` (`antigravity-desktop`, `language_server`, real `agy 1.5.31` CLI denial, `1 -> 0` closeout; live Touch ID `revoke` `NOT EXECUTED`, isolated `5/5` PASS)
    - Codex Desktop `26.1212.21740` (`codex-desktop`, Codex view only, 2-hop provenance, concurrent reverse-order, real `codex 0.177.3` CLI denial, `1 -> 0` closeout; live Touch ID `revoke` `NOT EXECUTED`, isolated `7/7` PASS)
    - DeepSeek Harness Desktop `0.3.0-rc.2` (`deepseek-desktop`, Connectors UI 4-item args, live toggle OFF `1 -> 0` + direct byte-for-byte UI delete restore; live Touch ID `revoke` `NOT EXECUTED`, isolated `5/5` PASS)
  - **Historical retained surface**: `Herdr.app 0.1.21` full GUI overlay & Chinese cards (`8/8` live checks on `a6cce2f`; supplemented by the `8dd8ab2` native smoke test above), plus the prior `5ef039c` baseline preserved in the ledger.
- **Explicit Phase 1 deferrals & non-substitutions**:
  - **`agy` CLI (`1.5.31`)**: fail-closed `BLOCKED / UNVERIFIED` (exit `13`, `block_reason="unsafe_configuration"`, `created=0`, `0` spend on `8dd8ab2`) under unsafe host `~/.gemini` overrides.
  - **`claude` (`2.1.346`) and `grok` (`1.0.112`) CLIs**: explicitly deferred by user during Phase 1 final acceptance.
  - **Live Touch ID `revoke` on `#16`–`#18`**: verified via isolated integration tests (`desktop_*` `24/24`) and proved live end-to-end on `#19` Claude Desktop, but real Touch ID `manage revoke` on Antigravity / Codex / DeepSeek Desktop was **`NOT EXECUTED`**.
  - **ChatGPT Work**: out of scope and never substitutes for Codex Desktop (`ChatGPT.app` Codex view only).
  - **Gemini** and **Kimi**: not tested in Phase 1.

For full Phase 1 revision provenance, CI counts, residual risks, and per-issue verification evidence, see the [Phase 1 Acceptance Ledger](docs/verification/issue-20-phase1-acceptance.md).

## Privacy, Retention & Troubleshooting

- [Privacy, Data Retention, and Cost Boundaries](docs/privacy-and-retention.md) — configurable SQLite retention (`[retention]` in `~/.config/patmat/config.toml`), schema v6 `notification_jobs` fields and retention/cleanup policy, `queue-resume-gate.json` independent queue/notification cutoffs, zero screen/answer persistence guarantees vs. external model/terminal logs, non-billable vs. billable commands, `Left in place:` uninstall behavior, and explicit `--purge-data`.
- [Troubleshooting Reference](docs/troubleshooting.md) — on-demand remediation by `patmat doctor` layer, runtime error codes, `--` separator and stdin body conventions.

## License

[MIT](LICENSE)
