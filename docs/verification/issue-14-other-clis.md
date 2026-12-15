# Issue #14 · Other Existing CLIs Verification Report (`agy`, `claude`, `grok` × `herdr` & `hc`)

> **Scope**: Reuse Issue `#13`'s `patmat selftest` harness (hardened per rulings Q20, Q27, `#80` Part 3, `#106`, `#147`, `#205`, `#221`, and `F16(b)`) to independently verify Antigravity CLI (`agy 1.5.30` / **`1.5.31`**), Claude Code (`claude 2.1.346`), and Grok Build (`grok 1.0.112`) across `herdr 0.9.5` and `hc 0.1.23` (`herdr-core` backend) with zero user-dotfile mutations and ownership-safe teardown.
> **Latest Live Candidate Revision (`agy 1.5.31` Fail-Closed Probe)**: `phase1-integration@8dd8ab221d32f4eacfe95fe54a9ed1f111942ee8` (`patmat 0.1.0`, `build_revision="8dd8ab2"`, locked release binary SHA-256 `ce36070e4193933ea73e6e188117babebe82a81864ede5e8f46982f648d78a63`, `7,955,808` bytes, daemon `d_50e18ced533887623d18b0127c63204b`, PID `32907`, `test_mode=false`; supersedes historical `4395b4b` probe preserved below)
> **Date**: `2026-12-15` (UTC, R2 Stage B Batch 4A locked candidate `8dd8ab2` `agy 1.5.31` zero-spend fail-closed probe; historical `4395b4b` `agy 1.5.30` probe `2026-12-13` UTC preserved below)
> **Redaction**: Zero credentials, tokens, raw transcripts, or full screens are persisted; only structured Q27 metadata, dotted config keys, markers, ask IDs, locations, SHA-256 digests, exit codes, and cleanup counts are recorded.

---

## 1. Executive Summary (Final Phase 1 Acceptance State — 6 Combinations)

| # | Client (Observed Version) | Host & Verified Surface | Candidate Revision | Transport / Native MCP | Final Phase 1 Status | Exit Code | Key Evidence | Cleanup |
| --- | --- | --- | --- | --- | --- | ---: | --- | --- |
| 1 | `agy` (`1.5.31`) | `herdr 0.9.5` (isolated headless session) | **`8dd8ab2`** | `patmat_cli` / `unverified_dotfile_freeze` | **`BLOCKED / UNVERIFIED`** *(honest fail-closed)* | `13` | `st_8a84c3066c5c1c2298a82518d0412461` (`121 ms`, nonce `a98226ceca3b69c9`, `block_reason="unsafe_configuration"`): failed closed in preflight (`created=0`, `0` spend) citing unsafe overrides in `~/.gemini/antigravity-cli/settings.json` & `~/.gemini/config/config.json` | `created=0, removed=0, retained=0, errors=0` |
| 2 | `agy` (`1.5.31`) | `hc 0.1.23` (`herdr-core` backend; `Herdr.app` GUI not run for `agy`) | **`8dd8ab2`** | `patmat_cli` / `unverified_dotfile_freeze` | **`BLOCKED / UNVERIFIED`** *(honest fail-closed)* | `13` | `st_8a84c3066c5c1c2298a82518d0412461` (`150 ms`, nonce `d2503571823f3f6c`, `block_reason="unsafe_configuration"`): identical fail-closed preflight block (`created=0`, `0` spend) | `created=0, removed=0, retained=0, errors=0` |
| 3 | `claude` (`2.1.346 (Claude Code)`) | `herdr 0.9.5` | Deferred in Phase B/C | `patmat_mcp` (`isolated_mcp_configured`, `trusted_subdirectory`) | **`DEFERRED BY USER`** | N/A *(historical `#14`: `13`)* | Explicitly skipped in final Phase B/C acceptance per user instruction (zero runs, zero spend). Historical `#14` probe (`st_a8cac51e`) hit billing past-due block after clean startup/identity. | N/A *(historical `#14`: `4/4` clean)* |
| 4 | `claude` (`2.1.346 (Claude Code)`) | `hc 0.1.23` (`herdr-core` backend) | Deferred in Phase B/C | `patmat_mcp` (`isolated_mcp_configured`, `trusted_subdirectory`) | **`DEFERRED BY USER`** | N/A *(historical `#14`: `13`)* | Explicitly skipped in final Phase B/C acceptance per user instruction (zero runs, zero spend). Historical `#14` probe (`st_a8cac51e`) hit billing past-due block after clean startup/identity. | N/A *(historical `#14`: `4/4` clean)* |
| 5 | `grok` (`1.0.112 (87734434fd21)`) | `herdr 0.9.5` | Deferred in Phase B/C | `patmat_mcp` (`isolated_mcp_configured`, `trusted_subdirectory`) | **`DEFERRED BY USER`** | N/A *(historical `#14`: `13`)* | Explicitly skipped in final Phase B/C acceptance per user instruction (zero runs, zero spend). Historical `#14` runs (`st_3edb0c53` / `st_ffd9f140`) hit SuperGrok quota block + TUI 3-line collapse + Event 2 unobserved. | N/A *(historical `#14`: `4/4` clean)* |
| 6 | `grok` (`1.0.112 (87734434fd21)`) | `hc 0.1.23` (`herdr-core` backend) | Deferred in Phase B/C | `patmat_mcp` (`isolated_mcp_configured`, `trusted_subdirectory`) | **`DEFERRED BY USER`** | N/A *(historical `#14`: `13`)* | Explicitly skipped in final Phase B/C acceptance per user instruction (zero runs, zero spend). Historical `#14` run (`st_57725937`) hit SuperGrok free-tier `resource-exhausted` quota block. | N/A *(historical `#14`: `4/4` clean)* |

> [!IMPORTANT]
> **Honesty & non-substitution boundaries**:
> 1. **`agy 1.5.31` is NOT a live Phase 1 PASS on this machine**: On **`8dd8ab2`** (`st_8a84c3066c5c1c2298a82518d0412461`, `exit 13`, `block_reason="unsafe_configuration"`, `created=0`, `0` paid calls — and earlier on `4395b4b` `st_b6ceeb46…`), `patmat selftest --client agy` properly fails closed as **`BLOCKED / UNVERIFIED`** because the user's shared `~/.gemini/antigravity-cli/settings.json` and `~/.gemini/config/config.json` contain permission-widening overrides not proven neutralized by `--settings`. A negative fail-closed block NEVER counts as a live Q&A pass; earlier pre-fix run `st_c97cae58` (`cfff25c`, `4/4 + 4/4`) is retained in Section 2.3 **strictly as historical functional evidence only, NOT as a live pass**.
> 2. **`claude` (`2.1.346`) and `grok` (`1.0.112`) are explicitly `DEFERRED BY USER`**: Per user instruction, neither CLI was re-run during final Phase B/C, Batch 4 (`5ef039c`), or R2 Stage B (`8dd8ab2`) acceptance (zero runs, zero spend). Neither is substituted by `codex` or `dsh`.
> 3. **`agy` native MCP vs Antigravity Desktop (`#16`)**: `agy` (`1.5.30` / `1.5.31`) has no `--mcp-config` flag (`mcp_status=unverified_dotfile_freeze`), and its shared `~/.gemini/config/mcp_config.json` was separately proven **denied** (`auth_denied`, `0 active connection(s)`) under Antigravity Desktop (`#16`) management pairing on both `5ef039c` (`agy 1.5.30`) and `8dd8ab2` (`agy 1.5.31`).

---

## 2. Antigravity CLI (`agy 1.5.31` / `1.5.30`) — Latest Fail-Closed Block & Historical Functional Evidence

### 2.1 Latest Live Probe on `8dd8ab2` (`agy 1.5.31`) — **`BLOCKED / UNVERIFIED` (Expected Fail-Closed, Exit `13`, `F16(b)` Live Proof)**

- **Run ID**: `st_8a84c3066c5c1c2298a82518d0412461` · **Daemon**: `d_50e18ced533887623d18b0127c63204b` (`client_build_revision == daemon_build_revision == "8dd8ab2"`, `client_binary_sha256 == daemon_binary_sha256 == ce36070e4193933ea73e6e188117babebe82a81864ede5e8f46982f648d78a63`)
- **Result**: **Exit `13`**, top-level `status="unverified"`, **`block_reason="unsafe_configuration"`** (per combination: `status="unverified"`, `reason_code="blocked"`, `block_reason="unsafe_configuration"`, `isolation="none"`, `transport="patmat_cli"`, `mcp_status="unverified_dotfile_freeze"`), total duration `304 ms` (`herdr`: `121 ms`, nonce `a98226ceca3b69c9`; `hc`: `150 ms`, nonce `d2503571823f3f6c`).
- **Resources created / paid calls**: `0` (`cleanup: { created: 0, removed: 0, retained: [], closed_bindings: 0, errors: [] }` on both hosts; zero host sessions spawned, zero `agy` processes started, zero paid calls). Running without `--allow-existing-auth` also failed closed with exit `2`.
- **Exact Preflight Guard Diagnostics Cited on Both Hosts**:
  - `~/.gemini/antigravity-cli/settings.json` (SHA-256 `87c9c3ad…908dec`, untouched): `toolPermission="always-proceed"` (widens beyond `request-review`), `allowNonWorkspaceAccess=true`, `permissions.allow` adds `14` inherited rule(s) outside the selftest wrapper.
  - `~/.gemini/config/config.json` (SHA-256 `0fa8f3d30a734c45b323ffc555cc63be1706e97062f015a175f15b7d6bfb481d`, untouched): all 4 unsafe `userSettings.*` keys (`permissionPreset="AGENT_PERMISSION_PRESET_TURBO"`, `nonWorkspaceFileAccessPolicy="AGENT_SETTING_POLICY_ALLOW"`, `autoExecutionPolicy="CASCADE_COMMANDS_AUTO_EXECUTION_EAGER"`, `enableTerminalSandbox=false`).

### 2.2 Historical Live Probe on `4395b4b` (`agy 1.5.30`, Superseded by `8dd8ab2` Above) — **`BLOCKED / UNVERIFIED` (Exit `13`)**

- **Command**:
  ```bash
  ./scripts/patmat selftest --host all --client agy --yes --allow-existing-auth --timeout 180 --json
  ```
- **Run ID**: `st_b6ceeb469f0384667831fce4344b0619` · **Exit Code**: `13` · **Status**: `unverified` (`reason_code: "blocked"`) · **Total Duration**: `264 ms` (`herdr`: `107 ms`, nonce `2a12b9059afd81f0`; `hc`: `126 ms`, nonce `6370dbc30d067185`)
- **Persisted redacted report**: `~/.local/state/patmat/selftest/st_b6ceeb469f0384667831fce4344b0619/report.json` (`0600`)
- **Resources created / paid calls**: `0` (`cleanup: { created: 0, removed: 0, retained: [], errors: [] }` on both `herdr` and `hc`; zero host sessions spawned, zero `agy` processes started, zero paid calls, zero dotfile mutations).
- **Exact Preflight Guard Diagnostics Cited on Both Hosts**:
  - `status="unverified"`, `reason_code="blocked"`, `isolation="none"`, `mcp_status="unverified_dotfile_freeze"`
  - Recursive `check_agy_shared_override_value` inspection of `~/.gemini/config/config.json` (SHA-256 `da9d4e831c22b25c755c3bdc3d3fb76f6f538956880760468c8c83556e9c416b`, untouched) detected and cited all **4** unsafe `userSettings.*` keys:
    1. `userSettings.permissionPreset="AGENT_PERMISSION_PRESET_TURBO"` (`widens shared permissions and is not proven neutralized by --settings`)
    2. `userSettings.nonWorkspaceFileAccessPolicy="AGENT_SETTING_POLICY_ALLOW"` (`allows non-workspace access and is not proven neutralized by --settings`)
    3. `userSettings.autoExecutionPolicy="CASCADE_COMMANDS_AUTO_EXECUTION_EAGER"` (`widens automatic command execution and is not proven neutralized by --settings`)
    4. `userSettings.enableTerminalSandbox=false` (`disables terminal sandboxing and is not proven isolated by --settings`)
- **Unblock Condition (for future live re-verification)**: Run on a profile/machine where `~/.gemini/config/config.json` does not set widening `userSettings.*` permission overrides (or once `agy` supports full settings isolation neutralizing shared `config.json`), then re-run `./scripts/patmat selftest --host all --client agy --yes --allow-existing-auth --timeout 180 --json`.

### 2.3 Historical Functional Evidence Only (NOT a Live Pass) — `st_c97cae58` on `cfff25c`

> [!WARNING]
> **Historical functional evidence only — NOT counted as a live Phase 1 PASS.**
> Run `st_c97cae58e82c498b48f2915f39541734` (`cfff25c`, pre-`6237435`/`4395b4b`) executed before the recursive `userSettings.*` preflight check was fixed (`MF-21` / Ruling `#205` Issue A / Ruling `#221`). Because `check_agy_shared_override_value` did not yet descend into `userSettings`, live `agy 1.5.30` sessions launched under the host's inherited `TURBO`/`ALLOW` config instead of failing closed. The protocol/functional data below is preserved strictly to document that `agy`'s `patmat_cli` transport, Event 1/Event 2 verification, strict 2-stage S3 reverse order, and S4 waiter cancellation functioned end-to-end when sessions ran, **without** claiming a compliant live pass.

- **Run ID**: `st_c97cae58e82c498b48f2915f39541734` (`cfff25c`, `203,531 ms`, `transport=patmat_cli`, `mcp_status=unverified_dotfile_freeze`, cleanup `8/8` removed, `0` errors)
- **`agy × herdr 0.9.5` (historical functional 4/4, nonce `40b7b6c8f4a2b0b1`, `106,355 ms`)**:
  - S1 `selftest-a-306818731221caa7baf1acaaa56ba158` (`delivered`, Event 1 + client Event 2 on `w1:p1`, `29,094 ms`)
  - S2 `selftest-r-d3e6ada89fea52b5fcdd078ea713a390` (`delivered`, Event 1 + client Event 2 on `w1:p3`, `31,546 ms`)
  - S3 A `selftest-a-41d98257bc16c5c414791a0dd431feb5` / B `selftest-b-4935d9eb32a242a1f3e07713cb9856b7` — strict 2-stage HOLD/RELEASE reverse order `["selftest-b","selftest-a"]` (`A.created 1797178320216 <= B.created 1797178321008 <= B.saved 1797178328562 < A.saved 1797178338652`, `19,176 ms`)
  - S4 `selftest-a-b7777122d0e89b20b2514b71b758104a` (waiter stopped before reply, reconnected cross-check matched, `6,115 ms`)
- **`agy × hc 0.1.23` (historical functional 4/4, nonce `fa40ae995437cb93`, `97,151 ms`)**:
  - S1 `selftest-a-5903e8527170c33594f9ab98bd1cb4e0` (`delivered`, Event 1 + client Event 2 on `t1`, `33,039 ms`)
  - S2 `selftest-r-31dd1bfaf19cce2a7349f82cb23f4328` (`delivered`, Event 1 + client Event 2 on `t3`, `27,135 ms`)
  - S3 A `selftest-a-370dcd342746e8590036855c78017481` / B `selftest-b-db1365563df2147864be27da3ae644cd` — strict 2-stage HOLD/RELEASE reverse order `["selftest-b","selftest-a"]` (`A.created 1797178412924 <= B.created 1797178413326 <= B.saved 1797178429700 < A.saved 1797178437475`, `25,262 ms`; superseded the earlier `d4bbfc1` forward-order `st_1547f99a`/`st_d1a08638` failure)
  - S4 `selftest-a-e46bf5b9282e64e115532712d637d401` (waiter stopped before reply, reconnected cross-check matched, `8,115 ms`)

*(Earlier `#14` ticket runs `st_c36936a3144f8bdbcedae21987330e23` and `st_8520dc60cb25e61e7a0894edbc5ddaec` on `ffd9ddd` pre-dated both `MF-21` and `MF-22` and are similarly superseded historical records.)*

---

## 3. Claude Code (`claude 2.1.346`) & Grok Build (`grok 1.0.112`) — **`DEFERRED BY USER`**

Both CLIs were explicitly marked **`DEFERRED BY USER`** for Phase 1 live acceptance (zero runs and zero paid spend during Phase B/C verification). Historical diagnostic observations captured during `#14` initial development are retained below for future re-run reference:

### 3.1 `claude 2.1.346 (Claude Code)` × `{herdr 0.9.5, hc 0.1.23}` — **`DEFERRED BY USER`**

- **Historical `#14` probe (`st_a8cac51e032f0f27577dc8a86bf6975b` on `ffd9ddd`, `30,614 ms`, exit `13`)**:
  - Launch & isolation: `--mcp-config <workspace>/claude-mcp.json --strict-mcp-config --tools "" --permission-mode dontAsk --allowedTools mcp__patmat__who,mcp__patmat__ask,mcp__patmat__reply,mcp__patmat__get_result,mcp__patmat__doctor --effort low`, `workspace_strategy=trusted_subdirectory` (zero writes to `~/.claude.json`).
  - Verified before billing block: all 3 panes/terminals started without trust dialogs, reported host-verified `herdr:claude` `agent_session` UUIDs / `hc` `reported=true` (`claude-code`), registered on `patmat who`, and received host prompts cleanly.
  - Runtime blocker observed: Claude subscription payment past due (`Claude Code can't use your Claude subscription, usually because a payment is past due`), classified honestly as `status="unverified"`, `reason_code="blocked"`, exit `13`, cleanup `8/8` (`0` errors).
- **Future re-run command (when user authorizes)**:
  ```bash
  ./scripts/patmat selftest --host all --client claude --workspace-root "$(pwd)/target" --yes --allow-existing-auth --timeout 180 --json
  ```

### 3.2 `grok 1.0.112 (87734434fd21)` × `{herdr 0.9.5, hc 0.1.23}` — **`DEFERRED BY USER`**

- **Historical `#14` probes (`st_3edb0c53`, `st_ffd9f140`, `st_57725937` on `4677549`, exit `13`)**:
  - Launch & isolation: isolated `<work_dir>/.grok/config.toml` (`[mcp_servers.patmat]`), `--leader-socket`, `--permission-mode dontAsk --allow MCPTool --deny Bash --deny Edit --deny Write --deny WebFetch`, `workspace_strategy=trusted_subdirectory` (zero writes to `~/.grok/config.toml` or `~/.grok/trusted_folders.toml`).
  - Observed live behavior before quota exhaustion: real Grok MCP `ask` + `reply` succeeded on S1/S2/S4 (`st_3edb0c53` S4 PASS) and earlier `hc` probe (`pmst-747524f8`), but full Q27 acceptance was blocked by: (a) Event 2 `client_requery_unobserved`, (b) Grok fullscreen TUI 3-line message collapse truncating long `[pat&mat reply …]` headers, and (c) free-tier `Upgrade to SuperGrok` / `resource-exhausted` quota block (honestly reported as `status="unverified"`, `reason_code="blocked"`, exit `13`, cleanup `4/4` per run).
- **Future re-run command (when user authorizes & quota is available)**:
  ```bash
  ./scripts/patmat selftest --host all --client grok --workspace-root "$(pwd)/target" --yes --allow-existing-auth --timeout 180 --json
  ```

---

## 4. Hardening Landed in `selftest.rs` & Offline Regressions

All `#14` / `MF-21` / `MF-22` / Ruling `#106` / `#147` / `#205` / `#221` guardrails are covered by deterministic offline unit & integration tests (`crates/patmat/src/selftest.rs` and `crates/patmat/tests/selftest_integration.rs`, zero paid model calls in CI):

1. **Recursive `agy` inherited-config guard (`6237435` / `4395b4b`)**: Inspects user `$HOME/.gemini*/{settings,config}.json` (recursively traversing `userSettings.*` and nested policy tables) and ancestor workspace `.gemini*/settings.json` before creating workspaces or launching hosts; fails closed (`status="unverified"`, `reason_code="blocked"`, exit `13`, `created=0`) whenever widening keys cannot be proven neutralized by `--settings`.
2. **Strict `--allow-existing-auth` separation (`MF-21` / Ruling `#147`)**: `--yes` / `--confirm-paid` alone cannot grant `$HOME` existing-auth reuse; requires separate `--allow-existing-auth` or two-step `/dev/tty` confirmation.
3. **Scope-restricted `<workspace>/bin/patmat` wrapper**: Forbids `manage`, `spawn`, `dismiss`, `daemon`, `selftest`, `mcp --manage`, unrelated request IDs (only `selftest-[abr]-<hex>`), and non-selftest targets; absolute wrapper path prevents `~/.zshrc` `PATH` shadowing.
4. **Strict Event 1 / Event 2 separation & strict S3/S4 invariants**: Distinct client-initiated Event-2 `get_result` check, strict 2-stage S3 HOLD/RELEASE reverse-order enforcement (`rb.saved_at < ra.saved_at`), strict 2-stage S4 waiter cancellation (`0 -> 1 -> 0`), and `cleanup_failed` escalation on any cleanup error.

---

## 5. Zero-Dotfile-Mutation & Cleanup Proof (`8dd8ab2` & Historical `4395b4b`)

Verified before and after `st_8a84c3066c5c1c2298a82518d0412461` (`8dd8ab2`, `11/11` monitored dotfiles 100% identical pre vs post; `~/.gemini/config/config.json` `0fa8f3d30a734c45b323ffc555cc63be1706e97062f015a175f15b7d6bfb481d`, `~/.gemini/antigravity-cli/settings.json` `87c9c3ade2f1354b4c079e0375a2e88758afaa369d0413f611a4b889c7908dec`, `~/.gemini/config/mcp_config.json` `614f30590ce9fcad639eb173cc7dedefa55ffe556a714d85a7124a7fe16e6cca`) and historical `st_b6ceeb469f0384667831fce4344b0619` (`4395b4b`):

| File / Symlink | SHA-256 (Historical `4395b4b`, Before & After) | Result |
| --- | --- | --- |
| `~/.gemini/config/config.json` | `da9d4e831c22b25c755c3bdc3d3fb76f6f538956880760468c8c83556e9c416b` | **IDENTICAL** |
| `~/.gemini/config/mcp_config.json` | `614f30590ce9fcad639eb173cc7dedefa55ffe556a714d85a7124a7fe16e6cca` | **IDENTICAL** |
| `~/.gemini/antigravity-cli/settings.json` | `87c9c3ade2f1354b4c079e0375a2e88758afaa369d0413f611a4b889c7908dec` | **IDENTICAL** |
| `~/.grok/config.toml` | `4aa15a410a922db8ca994401e66c8be43b39aa11348cd6535e3aa56da10bf875` | **IDENTICAL** |
| `~/.grok/trusted_folders.toml` | `bcadc66e5844492ec370dbc6d3330a1b443ce5fdfb634ae8d9045094d4bad6ff` | **IDENTICAL** |
| `~/.codex/config.toml` | `6285b33ff296b3e090bd918f98abd9ebd5369b291b8bb525b12879c5da52c65a` | **IDENTICAL** |
| `~/.local/bin/patmat` | `-> ~/pat-mat/scripts/patmat` | **UNCHANGED** |
