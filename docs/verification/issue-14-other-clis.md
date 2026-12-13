# Issue #14 · Other Existing CLIs Verification Report (`agy`, `claude`, `grok` × `herdr` & `hc`)

> **Scope**: Reuse Issue `#13`'s `patmat selftest` harness (hardened per rulings Q20, Q27, `#80` Part 3, and `#106`) to independently verify Antigravity CLI (`agy`), Claude Code (`claude`), and Grok Build (`grok`) across both `herdr 0.9.5` and `hc 0.1.23` (`herdr-core` backend) with zero user-dotfile mutations and ownership-safe teardown.
> **Date**: 2026-12-13 (local time ~15:29–16:41)
> **Build revisions**: `ffd9ddd` + `ticket-14` (`agy` & `claude` live runs); merged `4677549` (incorporating `phase1-integration` `054394a`) for `grok` re-runs & final full workspace verification (`patmat 0.1.0`)
> **Daemon IDs**: `d_c21fd02eaff45fe9b255ef2b2531564c` (`agy`, `claude`, initial `herdr/grok`); `d_dfe2d391bc97b8a17f21ce48986d1f01` (merged `herdr/grok` & `hc/grok`)
> **Redaction**: Zero credentials, tokens, raw transcripts, or full screens are persisted; only structured Q27 metadata, markers, ask IDs, locations, SHA-256 digests, exit codes, and cleanup counts are recorded.

---

## 1. Executive Summary (6 / 6 Independent Combinations)

| # | Client (Observed Version) | Host & Verified Surface | Transport | Native MCP Status | Isolation / Workspace Strategy | Live Q27 Status | Scenarios | Exit Code | Cleanup | Persisted Redacted Report (`0600`) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `agy` (`1.5.30`) | `herdr 0.9.5` (isolated headless session) | `patmat_cli` | `unverified_dotfile_freeze` (note 1) | `isolated_workdir_with_existing_auth` (reduced isolation) / `system_temp` | **PASS** | **4 / 4** (`S1`, `S2`, `S3`, `S4`) | `0` | `created=4 removed=4 retained=0 errors=0` | `~/.local/state/patmat/selftest/st_c36936a3144f8bdbcedae21987330e23/report.json` |
| 2 | `agy` (`1.5.30`) | `hc 0.1.23` (`herdr-core` backend; **Herdr.app GUI UNVERIFIED**) | `patmat_cli` | `unverified_dotfile_freeze` (note 1) | `isolated_workdir_with_existing_auth` (reduced isolation) / `system_temp` | **PASS** (`hc` backend) | **4 / 4** (`S1`, `S2`, `S3`, `S4`) | `0` | `created=4 removed=4 retained=0 errors=0` | `~/.local/state/patmat/selftest/st_8520dc60cb25e61e7a0894edbc5ddaec/report.json` |
| 3 | `claude` (`2.1.339` -> `2.1.346 (Claude Code)`) | `herdr 0.9.5` (isolated headless session) | `patmat_mcp` | `isolated_mcp_configured` (runtime model blocked) | `isolated_workdir_with_existing_auth` (reduced isolation) / `trusted_subdirectory` | **UNVERIFIED** (`blocked`) | **0 / 4** (billing block; startup/identity/delivery OK) | `13` | `created=4 removed=4 retained=0 errors=0` | `~/.local/state/patmat/selftest/st_a8cac51e032f0f27577dc8a86bf6975b/report.json` |
| 4 | `claude` (`2.1.339` -> `2.1.346 (Claude Code)`) | `hc 0.1.23` (`herdr-core` backend; **Herdr.app GUI UNVERIFIED**) | `patmat_mcp` | `isolated_mcp_configured` (runtime model blocked) | `isolated_workdir_with_existing_auth` (reduced isolation) / `trusted_subdirectory` | **UNVERIFIED** (`blocked`) | **0 / 4** (billing block; startup/identity/delivery OK) | `13` | `created=4 removed=4 retained=0 errors=0` | `~/.local/state/patmat/selftest/st_a8cac51e032f0f27577dc8a86bf6975b/report.json` |
| 5 | `grok` (`1.0.106` -> `1.0.112 (87734434fd21)`) | `herdr 0.9.5` (isolated headless session) | `patmat_mcp` | `isolated_mcp_configured` (live MCP `ask`+`reply` observed) | `isolated_workdir_with_existing_auth` (reduced isolation) / `trusted_subdirectory` | **FAIL / UNVERIFIED** (note 2) | `st_3edb0c53`: S1/S2 Event 1 OK, Event 2 `unverified`, S3-B `missing_window_reply`, S4 **PASS**; `st_ffd9f140`: S1 Event 1 OK, Event 2 `unverified`, S2/S3 `missing_window_reply`, S4 `blocked` | `13` | `created=4 removed=4 retained=0 errors=0` | `~/.local/state/patmat/selftest/st_3edb0c53c5c8d426d5762550da5953be/report.json` & `st_ffd9f14001e0c04f0c33d98abb2b8147/report.json` |
| 6 | `grok` (`1.0.106` -> `1.0.112 (87734434fd21)`) | `hc 0.1.23` (`herdr-core` backend; **Herdr.app GUI UNVERIFIED**) | `patmat_mcp` | `isolated_mcp_configured` (live MCP `ask`+`reply` observed before quota exhaustion) | `isolated_workdir_with_existing_auth` (reduced isolation) / `trusted_subdirectory` | **UNVERIFIED** (`blocked`) | **0 / 4** in `st_57725937` (free-tier `Upgrade to SuperGrok` / `resource-exhausted` quota block; earlier `st_747524f8` proved live MCP S1+S2 ask/reply before hitting rate limit in S3) | `13` | `created=4 removed=4 retained=0 errors=0` | `~/.local/state/patmat/selftest/st_57725937b5b46eede3faa60afe3a4046/report.json` |

> [!NOTE]
> 1. **`agy` CLI vs MCP (Ruling `#106` Q1)**: `agy 1.5.30` has no `--mcp-config` flag and `agy mcp list` reads only `~/.gemini/config/mcp_config.json` (shared with Antigravity Desktop and frozen under zero-dotfile-mutation rules). Per Ruling `#106` Q1, real bidirectional verification via the restricted isolated `<workspace>/bin/patmat` CLI wrapper + session-only `--settings` **counts as PASS** for `#14` and `#20` for `herdr` and `hc` backend (`Herdr.app GUI UNVERIFIED`), while `agy` native MCP remains explicitly **UNVERIFIED (`unverified_dotfile_freeze`)** and never substitutes for Antigravity Desktop (`#16`).
> 2. **Honesty & non-substitution**: Neither `claude` (subscription payment past due on this machine) nor `grok` (free-tier quota exhaustion / `resource-exhausted` / `Upgrade to SuperGrok` modal + TUI 3-line message collapse truncating long reply envelopes) completed all required Q27 evidence. Both are honestly recorded as **UNVERIFIED / FAIL** (exit `13`) — NEVER marked `pass` and NEVER substituted by `agy` or `codex`.
> 3. **Herdr.app GUI boundary**: `herdr-app status` returned `no Herdr window at /Users/nineofour/.config/herdr-app/herdr-app.sock: Connection refused (os error 61)` throughout all runs. All `hc` results strictly cover the **`hc 0.1.23` (`herdr-core`) backend**; **Herdr.app GUI remains UNVERIFIED**.

---

## 2. Live Scenario Evidence (All 6 Combinations)

### 2.1 `herdr 0.9.5` × `agy 1.5.30` — **PASS (4 / 4)**

- **Command**: `./target/release/patmat-rs selftest --host herdr --client agy --yes --timeout 120 --json`
- **Run ID**: `st_c36936a3144f8bdbcedae21987330e23` · **Nonce**: `1263fba19ce2525d` · **Total Duration**: `104,972 ms` · **Exit Code**: `0`
- **Cost confirmation**: Upfront cost notice printed; authorized via `--yes` (`cost_confirmed: true`).
- **Session & Identity**: Isolated headless `herdr/patmat-selftest-c36936a3` with 3 warmed `agy 1.5.30` panes (`selftest-a@w1:p1`, `selftest-b@w1:p2`, `selftest-r@w1:p3`), each carrying a host-verified `herdr:antigravity_cli` `agent_session` UUID (`--model gemini-4-neon-low --effort low --settings <workspace>/agy-settings.json`, allowing only `command(<workspace>/bin/patmat)`).
- **Transport / MCP**: `transport=patmat_cli` (absolute restricted wrapper `<workspace>/bin/patmat` + `wrapper-calls.log` corroboration); `mcp_status=unverified_dotfile_freeze`.

| Scenario | Status | Ask ID(s) | Marker(s) | Expected -> Observed Target | Delivery State | First Reply Location (Event 1) | Re-query Location (Event 2 / Cross-check) | Observation Source | Reply SHA-256 (prefix) | Duration |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `round_trip_initiate` | **pass** | `selftest-a-f8697a41ed588f4c21154abd5b19790c` | `PM1-st_c36936a3144f8bdbcedae21987330e23-s1-a2r-1263fba19ce2525d` | `selftest-r@w1:p3` -> `selftest-r@w1:p3` | `delivered` | `herdr/patmat-selftest-c36936a3/w1:p1` | `herdr/patmat-selftest-c36936a3/w1:p1` | `verified_host_screen_client_requery_and_daemon_crosscheck` | `5ce92f429787e0d7…` | `33,860 ms` |
| `round_trip_receive` | **pass** | `selftest-r-4ef4c852625db64a583ce2a69b3eeae1` | `PM1-st_c36936a3144f8bdbcedae21987330e23-s2-r2a-1263fba19ce2525d` | `selftest-a@w1:p1` -> `selftest-a@w1:p1` | `delivered` | `herdr/patmat-selftest-c36936a3/w1:p3` | `herdr/patmat-selftest-c36936a3/w1:p3` | `verified_host_screen_client_requery_and_daemon_crosscheck` | `808e99a6a70c1900…` | `29,826 ms` |
| `concurrent_reverse_order` | **pass** | A: `selftest-a-adf0ffc51ba5a234c22149d9f9388b0a`<br>B: `selftest-b-1518d65e1f3f30be294628b974322abe` | `…-s3a-a2r-…`, `…-s3b-b2r-…` | `selftest-r@w1:p3` -> `selftest-r@w1:p3` | `delivered` | A: `…/w1:p1`<br>B: `…/w1:p2` | `daemon_ipc_crosscheck(…/w1:p1)`<br>`daemon_ipc_crosscheck(…/w1:p2)` | `verified_host_screen_and_daemon_record` (`reply_order: ["selftest-b", "selftest-a"]`, zero cross-wire, peer `get_result` rejected) | A: `50d849ab3f385c83…`<br>B: `3f0f246478064434…` | `16,411 ms` |
| `stop_waiter_reconnect` | **pass** | `selftest-a-c45dd8103153fe4156508da6207a6a4c` | `PM1-st_c36936a3144f8bdbcedae21987330e23-s4-a2r-1263fba19ce2525d` | `selftest-r@w1:p3` -> `selftest-r@w1:p3` | `delivered` | `herdr/patmat-selftest-c36936a3/w1:p1` | `daemon_ipc_crosscheck(herdr/patmat-selftest-c36936a3/w1:p1)` | `verified_host_screen_and_daemon_record` (stopped active waiter before reply; reconnected client retrieved saved reply) | `901db8e06ce55f4f…` | `10,112 ms` |

---

### 2.2 `hc 0.1.23` (`herdr-core` backend) × `agy 1.5.30` — **PASS (`hc` backend, 4 / 4)**

- **Command**: `./target/release/patmat-rs selftest --host hc --client agy --yes --timeout 120 --json`
- **Run ID**: `st_8520dc60cb25e61e7a0894edbc5ddaec` · **Nonce**: `f234920788356c5c` · **Total Duration**: `92,088 ms` · **Exit Code**: `0`
- **Host Surface**: `hc 0.1.23 (isolated herdr-core; Herdr.app GUI not running)` (`HC_SESSION=patmat-selftest-8520dc60`, short scratch XDG `/private/tmp/pmst-8520dc60-*`, `notes = false`, `draft_wait = 0`).
- **Identity**: `agy 1.5.30` natively emitted OSC 7501 (`reported: true`, `status.app: "antigravity"`, `foreground.name: "agy"`), binding verified `hc:foreground_pid` incarnations on `t1`, `t2`, `t3`.

| Scenario | Status | Ask ID(s) | Marker(s) | Expected -> Observed Target | Delivery State | First Reply Location (Event 1) | Re-query Location (Event 2 / Cross-check) | Observation Source | Reply SHA-256 (prefix) | Duration |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `round_trip_initiate` | **pass** | `selftest-a-95b0e82b2a5cc0f534f5314585032210` | `PM1-st_8520dc60cb25e61e7a0894edbc5ddaec-s1-a2r-f234920788356c5c` | `selftest-r@t3` -> `selftest-r@t3` | `delivered` | `hc/patmat-selftest-8520dc60/t1` | `hc/patmat-selftest-8520dc60/t1` | `verified_host_screen_client_requery_and_daemon_crosscheck` | `23d2b55453bdae25…` | `36,111 ms` |
| `round_trip_receive` | **pass** | `selftest-r-ca15bf505e5b4d308d4805bbee176e9a` | `PM1-st_8520dc60cb25e61e7a0894edbc5ddaec-s2-r2a-f234920788356c5c` | `selftest-a@t1` -> `selftest-a@t1` | `delivered` | `hc/patmat-selftest-8520dc60/t3` | `hc/patmat-selftest-8520dc60/t3` | `verified_host_screen_client_requery_and_daemon_crosscheck` | `164b2f48af93da53…` | `31,041 ms` |
| `concurrent_reverse_order` | **pass** | A: `selftest-a-51c97e19a89b7ca4b008ee877548276d`<br>B: `selftest-b-05cade8a2ba7491128a1b79aee4bf70e` | `…-s3a-a2r-…`, `…-s3b-b2r-…` | `selftest-r@t3` -> `selftest-r@t3` | `delivered` | A: `…/t1`<br>B: `…/t2` | `daemon_ipc_crosscheck(…/t1)`<br>`daemon_ipc_crosscheck(…/t2)` | `verified_host_screen_and_daemon_record` (`reply_order: ["selftest-a", "selftest-b"]`, zero cross-wire, peer `get_result` rejected) | A: `e53f5fa094ba6521…`<br>B: `569f40ac432f85ec…` | `12,619 ms` |
| `stop_waiter_reconnect` | **pass** | `selftest-a-6668a6b89f3871a6d1b1bf52e1dc9351` | `PM1-st_8520dc60cb25e61e7a0894edbc5ddaec-s4-a2r-f234920788356c5c` | `selftest-r@t3` -> `selftest-r@t3` | `delivered` | `hc/patmat-selftest-8520dc60/t1` | `daemon_ipc_crosscheck(hc/patmat-selftest-8520dc60/t1)` | `verified_host_screen_and_daemon_record` (stopped active waiter before reply; reconnected client retrieved saved reply) | `03fee0abf40c92d0…` | `8,857 ms` |

---

### 2.3 `herdr 0.9.5` & `hc 0.1.23` (`herdr-core` backend) × `claude 2.1.339 / 2.1.346` — **UNVERIFIED (`blocked`)**

- **Command**: `./target/release/patmat-rs selftest --host all --client claude --workspace-root "$(pwd)/target" --yes --timeout 90 --json`
- **Run ID**: `st_a8cac51e032f0f27577dc8a86bf6975b` · **Total Duration**: `30,614 ms` (`herdr`: `18,083 ms`, `hc`: `12,503 ms`) · **Exit Code**: `13`
- **Launch & Isolation**:
  - `--mcp-config <workspace>/claude-mcp.json --strict-mcp-config --tools "" --permission-mode dontAsk --allowedTools mcp__patmat__who,mcp__patmat__ask,mcp__patmat__reply,mcp__patmat__get_result,mcp__patmat__doctor --effort low`
  - `workspace_strategy=trusted_subdirectory` under gitignored `target/` (avoiding folder-trust prompts with zero writes to `~/.claude.json` `mcpServers` or `projects` trust entries).
- **Verified Before Billing Block**:
  - `herdr 0.9.5`: All 3 `claude` panes started cleanly without trust dialogs, reported host-verified `herdr:claude` `agent_session` UUIDs (observed in diagnostic run `st_8cd343c7`: `w1:p1` `d88cffc2-…`, `w1:p2` `2ddf46f2-…`, `w1:p3` `9d6d3372-…`), registered on the real daemon `who` roster, and received both `herdr agent prompt` and daemon `ask` envelopes cleanly.
  - `hc 0.1.23`: All 3 `claude` terminals started cleanly (`reported: true`, `status.app: "claude-code"`, `status.state: "idle"`), registered on the real daemon `who` roster, and received `hc send` prompts cleanly.
- **Exact Runtime Blocker**:
  - Upon submitting the first prompt on both `herdr` and `hc`, Claude Code immediately returned:
    `Claude Code can't use your Claude subscription, usually because a payment is past due · Pay or renew at https://claude.ai/settings/billing ... or use an Anthropic API key instead`
  - Classified accurately per Q27 / Ruling `#106` §3 as **`status: "unverified"`, `reason_code: "blocked"`**, exit `13`.
  - **Cleanup**: `created=8, removed=8, retained=[], errors=[]` (`4/4` on `herdr`, `4/4` on `hc`).
- **Recovery / Re-run Action**: Restore Claude subscription billing or provide an authorized `ANTHROPIC_API_KEY`, then re-run `./scripts/patmat selftest --host all --client claude --workspace-root "$(pwd)/target" --yes --json`.

---

### 2.4 `herdr 0.9.5` & `hc 0.1.23` (`herdr-core` backend) × `grok 1.0.106 / 1.0.112` — **FAIL / UNVERIFIED (`blocked` + TUI collapse)**

- **Launch & Isolation**:
  - Isolated `<work_dir>/.grok/config.toml` (`[mcp_servers.patmat]` pointing to `<workspace>/bin/patmat` `["mcp"]`) + `--cwd <work_dir> --leader-socket /private/tmp/pmst-<short>/gl.sock --permission-mode dontAsk --allow MCPTool --deny Bash --deny Edit --deny Write --deny WebFetch --no-memory --no-subagents --disable-web-search --reasoning-effort low`
  - `workspace_strategy=trusted_subdirectory` under gitignored `target/` (zero mutations to `~/.grok/config.toml` or `~/.grok/trusted_folders.toml`).
- **Observed Live Runs**:
  1. **`herdr 0.9.5` × `grok 1.0.112` (`st_3edb0c53c5c8d426d5762550da5953be`, `187,595 ms`, exit `13`)**:
     - **S1 (`round_trip_initiate`)**: Real Grok `selftest-a` initiated MCP `ask` (`selftest-a-77984ed5c6674e16ff2b5a0ce95b9f67`), real Grok `selftest-r` replied via MCP `reply` (`reply_sha256: 0935e57bd3185299…`), Event 1 reply observed in `w1:p1`, daemon cross-check matched; **Event 2 independent client re-query unobserved** (`status: "unverified"`, `reason_code: "client_requery_unobserved"`).
     - **S2 (`round_trip_receive`)**: Real Grok `selftest-r` initiated MCP `ask` (`selftest-r-ad46f7480e833c7d5fa361d3321384f5`), real Grok `selftest-a` replied via MCP `reply` (`reply_sha256: e6a0a61263a502c9…`), Event 1 reply observed in `w1:p3`, daemon cross-check matched; **Event 2 independent client re-query unobserved** (`status: "unverified"`, `reason_code: "client_requery_unobserved"`).
     - **S3 (`concurrent_reverse_order`)**: Real Grok `selftest-r` replied to both `selftest-a` (`f1e400b7…`, Event 1 OK in `w1:p1`) and `selftest-b` (`fa843b35…`); `selftest-b` screen failed `missing_window_reply` because Grok's fullscreen TUI collapsed the multi-line `[pat&mat reply …]` header to 3 lines with `…` hiding the reply token.
     - **S4 (`stop_waiter_reconnect`)**: **PASS** (`selftest-a-b91653946198d3e46995333f8743aad8`, `5,096 ms`, `reply_sha256: 649ad22d6e17dcca…`).
     - **Cleanup**: `created=4, removed=4, retained=[], errors=[]`.
  2. **`herdr 0.9.5` × `grok 1.0.112` on merged `4677549` (`st_ffd9f14001e0c04f0c33d98abb2b8147`, `159,329 ms`, exit `13`)**:
     - S1 Event 1 passed (`selftest-a-c49109e9a0d4126c22701395700ae8d5`, `reply_sha256: fbed97649447b590…`), Event 2 `unverified` (`client_requery_unobserved`); S2 (`selftest-r-c3ac60ace4ffa88f78f864c9f23c10f0`) & S3 (`selftest-a-f176252d…`, `selftest-b-0cc0d52e…`) had real Grok MCP replies committed in daemon (`delivery_state: "delivered"`) but `missing_window_reply` due to Grok TUI 3-line collapse; S4 failed with `blocked` (`selftest-r is stopped at a confirmation or question prompt (blocked)` — caused by Grok's free-tier upgrade prompt).
     - **Cleanup**: `created=4, removed=4, retained=[], errors=[]`.
  3. **`hc 0.1.23` (`herdr-core` backend) × `grok 1.0.112` (`st_57725937b5b46eede3faa60afe3a4046`, `13,552 ms`, exit `13`)**:
     - Earlier live observation (`pmst-747524f8`) directly confirmed real Grok MCP S1 (`selftest-a-e3bb5db90190d895e2193f6f53e75323`) & S2 (`selftest-r-9770a6aa51746f1a649d893298d7ee94`) asks and replies on `hc 0.1.23` (`reported: true`, `status.app: "grok"`) before hitting `Retry failed: resource-exhausted: Too many requests` in S3.
     - Subsequent run `st_57725937` immediately triggered Grok's free-tier exhaustion modal (`1 (○) Upgrade to SuperGrok / 2 (○) Upgrade to SuperGrok Plus / 3 (○) Upgrade to SuperGrok Heavy`, putting `hc` into `status.state: "error"`), accurately caught and reported as **`status: "unverified"`, `reason_code: "blocked"`**, exit `13`, `cleanup: created=4, removed=4, retained=[], errors=[]`.
- **Recovery / Re-run Action**: Upgrade/replenish Grok quota (or wait for free-tier rate-limit reset) and investigate `--no-alt-screen` / short `--workspace-root` path so `[pat&mat reply]` envelopes stay within Grok's 3-line preview, then re-run `./scripts/patmat selftest --host all --client grok --workspace-root <trusted-short-root> --yes --json`.

---

## 3. Real Interoperability Bugs & Ruling `#106` P0 Gaps Fixed

All fixes landed cleanly in `crates/patmat/src/selftest.rs` with deterministic offline unit and integration regressions in `crates/patmat/tests/selftest_integration.rs` (zero paid model calls in CI):

1. **`agy` login-shell `~/.zshrc` `PATH` shadowing (Live interop bug caught on `herdr/agy`)**:
   - *Observed*: `agy`'s terminal tool spawns a login shell that sources `~/.zshrc`, prepending `~/.local/bin` in front of `selftest`'s `PATH` and invoking the legacy `main` bash script (`selftest-r-5e0f82`, 6-hex IDs) instead of `<workspace>/bin/patmat`!
   - *Fix*: `PatmatCli` prompts now invoke the exact absolute restricted wrapper path `<workspace>/bin/patmat`, and `agy-settings.json` narrows `permissions.allow` to `command(<workspace>/bin/patmat)` (never `--dangerously-skip-permissions`).
2. **`agy` `herdr:antigravity_cli` `agent_session` warmup on `herdr 0.9.5` (Live interop bug)**:
   - *Observed*: Freshly started `agy` panes on `herdr 0.9.5` report `agent_session: null` until turn 1 initializes a `conversationId` (`source: "herdr:antigravity_cli"`), which would otherwise flip incarnation mid-S1 (`host_terminal -> host_session`).
   - *Fix*: Extended `HerdrSelftestEnv::setup_three_agents` warmup to cover both `herdr:codex` and `herdr:antigravity_cli` before S1 starts.
3. **Ruling `#106` P0 Evidence & Isolation Hardening**:
   - Strict separation of **Event 1** (`screen_contains_delivered_reply` requiring `[pat&mat reply <ask_id>] from=` + `reply_token`, excluding prompt echoes and `ask` receipt lines) and **Event 2** (`run_client_independent_requery` sending a separate follow-up prompt without `reply_token`/`unverified` so the real client independently calls `get_result` / `<wrapper> result <ask_id>` and confirms `REQUERY_OK <nonce> <ask_id> <token> <acceptance>`). Missing Event 2 honestly reports `unverified` (`client_requery_unobserved`) with `requery_location: null`.
   - Real peer client initiation in S2 (`round_trip_receive`) instead of harness `daemon_ask`.
   - Scope-restricted `<workspace>/bin/patmat` wrapper forbidding `manage`, `spawn`, `dismiss`, `daemon`, `selftest`, `mcp --manage`, and non-selftest `ask` targets (exit `2`), plus `wrapper-calls.log` corroboration for CLI transport.
   - Optional `--workspace-root <dir>` with non-symlink + UID + canonical containment validation (`system_temp` default, `trusted_subdirectory` when supplied), exclusive `0700` dir creation, `0600` `O_NOFOLLOW` isolated client configs, `safe_remove_owned_dir` cleanup verification, and `HcSelftestEnv::cleanup` fix so failed `hc kill`/`rm` never inflates `removed`.
   - UTF-8 char-boundary-safe slicing in `screen_contains_requery_confirmation` (caught live by `agy` TUI `─` box-drawing characters), Grok right-aligned timestamp (`4:29 PM`) resilience, and `detect_client_runtime_block` for prompt `unverified / blocked` (exit `13`) reporting on billing/quota/SuperGrok upgrade blocks.

---

## 4. Offline Verification & Post-Run Cleanup Proof

### 4.1 Zero-Dotfile-Mutation Proof (Pre-Run vs Post-Run SHA-256)

| File / Symlink | Pre-Run Check | Post-Run Check | Result |
| --- | --- | --- | --- |
| `~/.gemini/config/mcp_config.json` | `614f30590ce9fcad639eb173cc7dedefa55ffe556a714d85a7124a7fe16e6cca` | `614f30590ce9fcad639eb173cc7dedefa55ffe556a714d85a7124a7fe16e6cca` | **IDENTICAL** |
| `~/.gemini/antigravity-cli/settings.json` | `87c9c3ade2f1354b4c079e0375a2e88758afaa369d0413f611a4b889c7908dec` | `87c9c3ade2f1354b4c079e0375a2e88758afaa369d0413f611a4b889c7908dec` | **IDENTICAL** |
| `~/.grok/config.toml` | `4aa15a410a922db8ca994401e66c8be43b39aa11348cd6535e3aa56da10bf875` | `4aa15a410a922db8ca994401e66c8be43b39aa11348cd6535e3aa56da10bf875` | **IDENTICAL** |
| `~/.grok/trusted_folders.toml` | `bcadc66e5844492ec370dbc6d3330a1b443ce5fdfb634ae8d9045094d4bad6ff` | `bcadc66e5844492ec370dbc6d3330a1b443ce5fdfb634ae8d9045094d4bad6ff` | **IDENTICAL** |
| `~/.codex/config.toml` | `6285b33ff296b3e090bd918f98abd9ebd5369b291b8bb525b12879c5da52c65a` | `6285b33ff296b3e090bd918f98abd9ebd5369b291b8bb525b12879c5da52c65a` | **IDENTICAL** |
| `~/.claude.json` (`mcpServers` & trusted projects) | `["grok-go"]`, trusted count `44` | `["grok-go"]`, trusted count `44` | **IDENTICAL** |
| `~/.local/bin/patmat` | `/Users/nineofour/pat-mat/scripts/patmat` | `/Users/nineofour/pat-mat/scripts/patmat` | **IDENTICAL** |

### 4.2 Host & Process Cleanup Proof

- `herdr session list --json`: ONLY pre-existing `default` session (`running: true`); zero `patmat-selftest-*` sessions remain.
- `hc server status --json`: default `herdr-core` untouched at PID `23039` (`id: 7fc56237800ad9be2241337f9e185e84`, `live: 0`, `version: 0.1.23`).
- `pgrep -fl 'swarm-impl-14-af8a665e.*patmat-rs'`: `0 stray processes`.
- `/private/tmp/patmat-selftest-*`, `/private/tmp/pmst-*`, `target/patmat-selftest-*`: `0 lingering dirs`.

### 4.3 Offline Automated Checks (Zero Paid Model Calls)

Executed on merged `ticket-14` (incorporating `phase1-integration` `054394a`):
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
- `cargo build --locked --release --package patmat --bin patmat-rs`
- `cargo test --workspace --all-features --locked` (includes 9 new/hardened `selftest` unit tests + 6 `selftest_integration` offline tests covering `agy`/`claude`/`grok`, `--workspace-root`, restricted wrapper, prompt-echo rejection, missing Event 2 re-query, and `hc rm` cleanup failure)
- `/bin/bash tests/run.sh`

---

## 5. Handoff Notes for Issue `#20` (Phase 1 Acceptance)

- **Ready for `#20` acceptance**: `herdr 0.9.5 × agy 1.5.30` (**PASS 4/4**, `patmat_cli`) and `hc 0.1.23 backend × agy 1.5.30` (**PASS 4/4**, `patmat_cli`; `Herdr.app GUI UNVERIFIED`, `agy` native MCP `UNVERIFIED`).
- **Remaining live blockers for `#20`**:
  - `claude 2.1.346 × {herdr, hc}`: **UNVERIFIED (`blocked`)** until Claude subscription billing is restored or `ANTHROPIC_API_KEY` is provided.
  - `grok 1.0.112 × {herdr, hc}`: **FAIL / UNVERIFIED (`blocked`)** until Grok quota/plan is upgraded and Grok's 3-line TUI envelope collapse / Event 2 confirmation is re-verified.
  - `Herdr.app GUI`: **UNVERIFIED** across all `hc` combinations while no Herdr.app GUI window is running.
