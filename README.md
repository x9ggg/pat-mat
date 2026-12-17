# pat&mat

English | [简体中文](README.zh-CN.md)

pat&mat is a skill and local collaboration runtime that lets coding agents collaborate across projects and CLI tools in [herdr](https://github.com/herdrdev/herdr), an open-source terminal workspace manager, and in the [Herdr app](https://herdr.dev), its desktop app, whose terminals use herdr-core (`hc`). It also provides explicit local management entry points (CLI and Desktop MCP) backed by a shared resident Rust daemon (`patmat-rs`).

## What it does

- Connect agents so they can ask each other questions or hand off work, with persistent request IDs (`ask_id`) and replies returning to the original conversation.
- Start and dismiss sub-agents (`spawn` / `dismiss`) to work on tasks or review changes, with default protection against dismissing a busy sub-agent.
- Show each agent’s name, role, and current task in the herdr sidebar, or in a floating cards window in the Herdr app.
- Let you coordinate live agents from a plain macOS terminal (`patmat manage`) or paired macOS Desktop apps (`patmat-manage`) without borrowing a terminal pane’s agent identity.
- Let you coordinate agents in plain language, without learning commands.

The skill documentation and `patmat` output are in English. Your agent relays them in your language and writes card details and messages in your language.

## Install

Requires:
- **macOS** with [herdr](https://github.com/herdrdev/herdr) and/or the [Herdr app](https://herdr.dev) (`hc`)
- **Runtime tools**: `curl`, `git`, `jq`, and at least one supported coding agent CLI
- **Build prerequisites** (to compile `patmat-rs` from source, unless `PATMAT_BIN` points to an existing executable):
  - **Rust `1.85+`** (MSRV `1.85`, Cargo; install or update via `https://rustup.rs`)
  - **macOS Xcode Command Line Tools** (`/usr/bin/clang` and `/usr/bin/ar`, via `xcode-select --install`, required to compile the native macOS authentication/provenance helper `macos_auth.m`)

1. Run the installer:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.sh | bash
   ```

   Before modifying an existing `~/pat-mat` checkout, `install.sh` runs a **pre-upgrade build-dependency preflight** checking `cargo`, `rustc >= 1.85.0`, `/usr/bin/clang`, and `/usr/bin/ar` (or `PATMAT_BIN`). If prerequisites are missing, it aborts before pulling so an already-working installation is not left broken.

   It clones or updates `~/pat-mat`, builds `patmat-rs`, and configures installed Claude Code, Codex, Grok, and Antigravity CLIs, the herdr sidebar, and the Herdr app’s cards window. You can rerun it to update (set `PATMAT_REF=<tag>` to pin a release), or run `patmat uninstall` to remove the configuration it added. Check the output for skipped steps and PATH notices.
2. Run `herdr` or open the Herdr app, then start or restart your agent in a pane. It will post a card when it receives a task. In an app terminal, start Codex by hand with `codex --no-daemon`; the app launcher and `patmat spawn` already do this.
3. If setup reports unfinished steps, you use another CLI, a custom sidebar, or a sandbox, or you want to pre-authorize and warm up CLIs for a project up front (directory trust, first-time MCP approvals), tell your agent **“Set up pat&mat”** or **“Pre-authorize pat&mat for this project.”** It uses the [pat-mat skill](SKILL.md) and `patmat doctor`.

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

## MCP

### Ordinary in-host MCP (`patmat mcp`)

`patmat mcp` runs the native Rust stdio MCP server exposing **16 ordinary tools** inside `herdr` or the Herdr app (`hc`):

- `me`, `who`, `card`, `ask`, `reply`, `get_result`, `tell`, `cancel_task`, `spawn`, `steer`, `stop`, `dismiss`, `peek`, `answer`, `doctor`, `list_presets`

It is designed for CLIs whose sandbox blocks the `patmat` command or CLIs without skills. Outside `herdr` and the Herdr app, `patmat mcp` **fails closed with 0 tools** (`tools/list -> []`) and rejects tool calls. The installer registers it automatically for Codex; `patmat help` shows the commands to register other CLIs.

Antigravity asks for authorization the first time each MCP tool is called; you can choose to save it long-term. Its terminal sandbox blocks the socket: in herdr the command fails immediately and can be rerun outside the sandbox; in the Herdr app each command waits 15 seconds before failing. MCP avoids that wait.

### Management Entry (CLI & Desktop MCP)

Management entry points let you inspect and message live agents across both `herdr` and `hc` sessions with management sender identity (`from.type == "management"`, `pane_id=null`, `session_id=null`) without borrowing any pane’s agent identity:

- **Explicit Management CLI (`patmat manage`)**:
  - Commands: `patmat manage who`, `patmat manage ask`, `patmat manage result`, `patmat manage cancel`, `patmat manage pair`, `patmat manage revoke`, `patmat manage connections`.
  - Works from a plain macOS terminal or inside `herdr` / `hc`. Every management CLI operation requires **local user authentication** (macOS Touch ID / password via `LocalAuthentication`); canceling authentication fails closed (exit `9`, `auth_denied`) with zero requests created and zero deliveries.
- **Desktop Management MCP Server (`patmat-manage`)**:
  - Separate stdio entry (`<verified-patmat-rs> mcp --manage --client <client-id>`) exposing strictly **3 read/discovery/Q&A management tools**: `list_agents`, `ask_agent`, and `get_result` (zero file-write, shell-execution, `spawn`, or `dismiss` tools).
  - Pairing via `patmat manage pair <client-id> --app "<path>"` verifies the macOS application bundle signature via `Security.framework`, stores the credential only in a private `0600` daemon state file (never in Desktop config files), and emits registration guidance pointing directly to the daemon’s **verified canonical `patmat-rs` binary path** (not the `~/.local/bin/patmat` Bash shim).
  - Runtime connections enforce both verified macOS launcher provenance and live peer `patmat-rs` executable identity: standalone shell and standalone CLI invocations (including shared-config `agy` / `codex` CLIs and ordinary in-app `bash` sub-shells) fail closed (`tools/list -> []`, `auth_denied`), subject to the per-app desktop-host residual boundaries disclosed below.
  - **Desktop Pairing Security Disclosures** *(review before pairing)*:
    - **Claude Desktop (`claude-desktop`)**: Artifact Apps granted `full-access` share the same `Contents/Helpers/disclaimer` launch helper provenance chain as MCP. Do not grant `full-access` to untrusted Artifacts while `claude-desktop` is paired.
    - **DeepSeek Harness Desktop (`deepseek-desktop`)**: Connectors MCP and the built-in `bash` tool share `dsh-desktop-host`; in-place `bash -> execve` process replacement (`exec <patmat-rs> ...`) cannot be distinguished by parent-PID ancestry alone. Restrict or gate untrusted automated `bash` execution while paired, and run `patmat manage revoke deepseek-desktop` when unused.
    - Management MCP currently exposes strictly the 3 discovery/Q&A tools above (`list_agents`, `ask_agent`, `get_result`). See each client’s setup and security runbook for full boundaries and mitigations.
  - Setup runbooks: [Claude Desktop](docs/desktop/claude.md), [Antigravity Desktop](docs/desktop/antigravity.md), [Codex Desktop](docs/desktop/codex.md), and [DeepSeek Harness Desktop](docs/desktop/deepseek.md).

## `dsh` (DeepSeek CLI) Phase 1 & Phase 2 Boundary

In Phase 1 and Phase 2, `dsh` (`0.2.2-rc.5`) is **not** enabled for ordinary production spawning or pane-input delivery:

- Plain pane-input text delivery to `dsh` is permanently forbidden.
- Ordinary `patmat spawn dsh` (and ordinary MCP `spawn.kind`) stays disabled (`client_unsupported`, exit `12`).
- `dsh` is supported **only** via the controlled, isolated-`HOME` daemon-held ACP stdio selftest adapter (`patmat selftest --client dsh`). DeepSeek Harness Desktop (`deepseek-desktop`) is paired and used completely independently of `dsh` CLI.

## Support & Verification Scope

`patmat doctor --no-start` passively compares local host and CLI versions against a static tested-version baseline table. A version change emits a non-blocking notice so you can still choose to continue; matching a historical baseline version alone does not prove live round-trip compatibility on your machine.

### Phase 2 Integration Candidate & Acceptance Ledger (`#34`)

- **Recorded Phase 2 baseline code candidate (`622c4af` on `phase2-integration`; `main` untouched at `938b06b`, frozen spec/ADR/schema baseline `20e05b0`)**:
  - Covers `#21`–`#33` (`schema_version = 2`, 15 ordinary in-host MCP tools with non-blocking async `spawn`/waits, 3 management MCP tools, 0 ordinary tools outside host, configurable `[retention]`, install `--dry-run`/ownership protection, managed sub-agent turns, `peek`/`steer`/`stop`/`answer`, and strict zero screen/answer persistence).
  - **Recorded on `622c4af`** (see `#34` ledger for exact binary SHA-256 and per-module provenance): offline static/MSRV `1.85.0`/test suite (`605` unique Rust tests / `964` executions + `76` Bash cases, `0` failed) and isolated live `codex 0.177.3 × {herdr 0.9.5, hc 0.1.23}` workflows with `0`-hit canary zero-persistence scans. Post-audit hardening on `phase2-integration` (install ownership & WAL-incomplete safety, conservative roster-miss liveness, strict `InputState::Empty` startup readiness, `hc` `peek` degradation warnings, non-blocking MCP `spawn`, and zero-write passive `daemon status`/`stop`) is tracked incrementally in `#34` without overwriting `622c4af` historical provenance.
  - **Explicit Phase 2 boundaries & non-substitutions**:
    - **`kimi` (`#25`)**: `offline-verified` (`kimi_adapter_integration` `5/5`), live CLI **`UNVERIFIED`** (`kimi`/`kimi-code`/`kimi-cli` absent on host).
    - **Independent OS account / VM release-artifact acceptance (`#34` AC1)**: **`PENDING_USER_ENV`** (must run outside the primary user account using the checklist in `#34` §8.2).
    - **`claude`, `grok`, `agy` live Phase 2 CLIs**: **`DEFERRED BY USER`** (`codex 0.177.3` is the designated `#34` live target); ordinary `spawn dsh` stays disabled (exit `12`).
    - **`Herdr.app 0.1.21` GUI visual re-render**: intentionally undisturbed during automated acceptance (`mods/patmat/main.js` syntax/contracts and live `patmat.*` token projections verified).
- Full Phase 2 provenance, binary SHA-256 hashes, live observations vs. inferences, and the `PENDING_USER_ENV` release checklist are maintained in the [Phase 2 Acceptance Ledger (#34)](docs/verification/issue-34-phase2-acceptance.md).

### Historical Phase 1 Baseline & Accepted Candidate (`8dd8ab2`)

- **Static tested baselines checked by `patmat doctor`**:
  - Hosts: `herdr 0.9.5`, `hc 0.1.23` (`herdr-core` backend), `Herdr.app 0.1.21` GUI *(legacy pre-daemon README baseline was `herdr 0.9.5` and `Herdr app 0.1.18` / `herdr-core 0.1.22`)*.
  - CLIs with Phase 1 live functional pass: `codex 0.177.3` (ordinary CLI + isolated selftest S1–S4 on `herdr` and `hc`), `dsh 0.2.2-rc.5` (`dsh_acp` controlled ACP selftest only; ordinary `spawn dsh` disabled).
- **Historical Phase 1 locked code candidate (`8dd8ab2`, release binary SHA-256 `ce36070e…`) live verification scope**:
  - **R2 security & reliability hardening closed on `8dd8ab2`**: `S1` credential dir-FD `*at` recovery & `PreparedCredentialRemoval` checks (`Cargo.lock` `+1` line `patmat-store -> "libc"`), `S2`/`P5` isolated `dsh` dir permissions & dual-layer fail-closed `hc` cleanup, `S3` Store mutex self-deadlock & SQLite error-swallowing elimination, `S4` bounded `known_dsh_instances` (`4096`) with atomic RAII reservation, `S5`/`P4` `test-support` commit-fault gating, live `hc 0.1.23` `hc get` PID backfill, independent dual-axis `/code-review` APPROVE (`0` MUST-FIX, `0` SHOULD-FIX), and 9/9 offline CI gates (`361` unique Rust tests + `64` Bash tests, `0` retries). `P3` (`doctor --no-start` `prod_runtime_isolated` for Release install smoke-test isolation) is adjudicated `DEFER` and kept intact.
  - **Passed live from scratch on `8dd8ab2`**: `codex 0.177.3` dual-host S1–S4 selftest (`8/8`), `dsh 0.2.2-rc.5` ACP dual-host zero-auth probe + S1–S4 (`8/8`, zero pane-input) + isolated `hc` mid-launch cleanup + `hc` status-unavailable fail-closed refusal (`0` `kill`/`rm`/`stop`), dual-host `spawn`/`dismiss` (`herdr` pre-turn-1 & turn-1 in-place upgrade; `hc` busy protection), explicit Management CLI (`patmat manage` in plain terminal, `herdr`, `hc` + Touch ID cancel negative), passive `doctor --no-start` (cold `36` / warm `41` checks), `Herdr.app 0.1.21` native smoke test (Chinese cards, sub-agent `tell`/`ask`/`reply`/`dismiss`), and all **4 Desktop clients × 2 hosts (`8/8` live GUI)**:
    - Claude Desktop `19.9903.1` (`claude-desktop`, policy v2 `disclaimer`, offline late reply + reconnect, **live F7 credential rotation**, and **live real Touch ID `patmat manage revoke`** + re-pair recovery)
    - Antigravity Desktop `2.41.1` (`antigravity-desktop`, `language_server`, real `agy 1.5.31` CLI denial, `1 -> 0` closeout; live Touch ID `revoke` `NOT EXECUTED`, isolated `5/5` PASS)
    - Codex Desktop `26.1212.21740` (`codex-desktop`, **Codex view only**, 2-hop provenance, concurrent reverse-order, real `codex 0.177.3` CLI denial, `1 -> 0` closeout; live Touch ID `revoke` `NOT EXECUTED`, isolated `7/7` PASS)
    - DeepSeek Harness Desktop `0.3.0-rc.2` (`deepseek-desktop`, Connectors UI 4-item args, live toggle OFF `1 -> 0` + direct byte-for-byte UI delete restore; live Touch ID `revoke` `NOT EXECUTED`, isolated `5/5` PASS)
  - **Historical retained surface**: `Herdr.app 0.1.21` full GUI overlay & Chinese cards (`8/8` live checks on `a6cce2f`; `mods/patmat/main.js` unchanged since `a6cce2f`, supplemented by the `8dd8ab2` native smoke test above), plus the prior `5ef039c` baseline preserved in the ledger.
- **Explicit deferrals & non-substitutions** (never counted as current Phase 1 live pass):
  - **`agy` CLI (`1.5.31`)**: fail-closed `BLOCKED / UNVERIFIED` (exit `13`, `block_reason="unsafe_configuration"`, `created=0`, `0` spend on `8dd8ab2`) under unsafe host `~/.gemini/antigravity-cli/settings.json` and `~/.gemini/config/config.json` overrides; safety guard is intentionally kept fail-closed.
  - **`claude` (`2.1.346`) and `grok` (`1.0.112`) CLIs**: explicitly deferred by user during Phase 1 final acceptance (including concurrent Claude Code CLI sender separation; earlier legacy shell-era tests on `Herdr app 0.1.18` do not substitute for Phase 1 daemon acceptance).
  - **Live Touch ID `revoke` on `#16`–`#18`**: verified via isolated integration tests (`desktop_*` `24/24`) and proved live end-to-end on `#19` Claude Desktop, but real Touch ID `manage revoke` on Antigravity / Codex / DeepSeek Desktop was **`NOT EXECUTED`** (Claude Desktop’s live revoke never substitutes for them).
  - **ChatGPT Work**: out of scope and never substitutes for Codex Desktop (`ChatGPT.app` Codex view only).
  - **Gemini** and **Kimi**: not yet tested.

For full revision provenance, CI counts, residual risks, and per-issue verification evidence, see the [Phase 1 Acceptance Ledger](docs/verification/issue-20-phase1-acceptance.md).

## Privacy, Retention & Troubleshooting

- [Privacy, Data Retention, and Cost Boundaries](docs/privacy-and-retention.md) — configurable SQLite retention (`[retention]` in `~/.config/patmat/config.toml`), zero screen/answer persistence guarantees vs. external model/terminal logs, non-billable vs. billable commands, `Left in place:` uninstall behavior, and explicit `--purge-data`.
- [Troubleshooting Reference](docs/troubleshooting.md) — on-demand remediation by `patmat doctor` layer, runtime error codes, `--` separator and stdin body conventions.

## License

[MIT](LICENSE)
