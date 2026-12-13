# Issue #20 · Phase 1 Unified Cross-Verification & Acceptance Ledger (`[17] 第一期总验收`)

> **Baseline (`main`)**: `a0e60b68e48eeb960939c55398138b4322517d1d` (untouched)
> **Final Phase 1 Candidate Tip**: `phase1-integration@f10507fe87457ad9d491d49402c82da427a1ba44` + `docs-live-evidence@705d0c2` + `fix-delta-review@f362158` (incorporating `8ad7071` 23/23 code-review closure, `a6cce2f` `Herdr.app` GUI surface pass, `4395b4b` strict S3/S4 & recursive `agy` guard pass, `c977a1b`/`f10507f` Claude Desktop v2 `disclaimer` policy + Ruling `#234` updates, and `f362158` final delta-review closure of `MF-D1..MF-D3` + `SF-D1..SF-D5`)
> **Patmat / Daemon Version**: `0.1.0` (`proto=1`, `schema=1`, `test_mode=false`)
> **Verified Hosts**: `herdr 0.9.5` (isolated headless sessions), `hc 0.1.23` (`herdr-core` backend), and **`Herdr.app 0.1.21` GUI** (isolated unfocused spaces)
> **Verification Date**: 2026-12-13 (UTC) / 2026-12-14 (CST)
> **Honesty & Non-Substitution Invariant**: `ISOLATED MCP PASS` and `OFFLINE PASS` never substitute for real client or Desktop GUI / Touch ID acceptance; one client's pass never substitutes for another client or host; every deferral, fail-closed block, and residual risk is recorded explicitly below.

---

## Overall Verdict: `PHASE 1 ACCEPTED WITH EXPLICIT DEFERRALS & RESIDUAL RISKS`

All implemented Phase 1 deliverables (`#4`–`#20`), offline CI checks (`254/254` Rust + `63/63` Bash), 4-slice blind code review (`23/23` MUST-FIX) + final delta review (`3/3` MUST-FIX `MF-D1..MF-D3` & `5/5` SHOULD-FIX `SF-D1..SF-D5` fixed in `f362158`, re-reviewed **PASS, 0 remaining MUST-FIX**), `Herdr.app 0.1.21` GUI verification (`8/8`), authorized non-blocked live CLIs (`codex` & `dsh` × 2 hosts = `4/4` combos / `16/16` strict S1–S4 scenarios), and **all 4/4 Desktop clients × 2 hosts (`8/8` live GUI cells)** have **PASSED** live verification on `phase1-integration` (`a6cce2f` / `4395b4b` / `f10507f` / `f362158`). Remaining non-passing items are strictly bounded, explicit, and documented in Section 7 (`agy` fail-closed host-config block, user-deferred `claude`/`grok` CLIs, isolated-only live `revoke` Touch ID coverage, local `shellcheck` absence, permanently disabled `spawn dsh`, Codex `safe_to_suggest_shared_write=false`, and Claude Artifact `full-access` `disclaimer` residual risk).

| Acceptance Axis | Final Status | Exact Summary |
|---|---|---|
| **Offline Deterministic Verification (CI on `f362158`)** | **PASS** | Rust default **`160/160`**, Rust `--all-features` **`254/254`** (incl. `phase1_acceptance` `3/3`, `desktop_*` `20/20`, `dsh_acp` `16/16`, `selftest` `14/14`), Bash contract suites **`63/63`** (`9/9`, Bash `3.2.57`), `0` paid model calls. *(Note: `shellcheck` is not installed locally.)* |
| **4-Slice Blind Review & Final Delta Review** | **PASS (`23/23` + `3/3` MUST-FIX, `5/5` SHOULD-FIX resolved)** | Baseline 4-slice blind review resolved `23/23` MUST-FIX + `#113` CI flake on `8ad7071`; final delta review (`8ad7071..f10507f`) resolved `3/3` MUST-FIX (`MF-D1..MF-D3`) + `5/5` SHOULD-FIX (`SF-D1..SF-D5`) in `f362158` and re-reviewed **PASS (`0` remaining MUST-FIX, `0` regressions)**. |
| **Live `Herdr.app 0.1.21` GUI Surface (`a6cce2f`)** | **PASS (`8/8` checks)** | Hot-swapped `mods/patmat/main.js`, native `Agents` sidebar + `pat&mat` floating overlay, Chinese cards & `--doing ""`, live `codex` `ask`/`reply`/`result` + status dots, parent-child `spawn`/`dismiss`, `pane.focus`/`terminal.peek`, `dsh` `KNOWN_AGENT_RE` exclusion, `/exit` plain-shell exclusion, clean reverse teardown. |
| **Live 5 CLIs × 2 Hosts (10 combos, `4395b4b`)** | **4 PASS / 2 BLOCKED (fail-closed) / 4 DEFERRED BY USER** | **PASS (4)**: `codex × {herdr, hc}` (`4/4 + 4/4` strict S1–S4), `dsh × {herdr, hc}` (`4/4 + 4/4` strict S1–S4, read-only Cordis FD-3, `pane_input_writes=0`, ACP Flash; zero-cred probe exit `13`; `spawn dsh` stays disabled exit `12`).<br>**`BLOCKED / UNVERIFIED` (2, expected fail-closed)**: `agy × {herdr, hc}` (`exit 13`, `created=0`, 0 paid calls, citing all 4 unsafe `userSettings.*` keys in `~/.gemini/config/config.json`; earlier `st_c97cae58` 4/4+4/4 retained strictly as historical functional evidence only, NOT a live pass).<br>**`DEFERRED BY USER` (4)**: `claude` (`2.1.346`) & `grok` (`1.0.112`) × `{herdr, hc}` (0 runs, 0 spend in final Phase B/C). |
| **Live 4 Desktops × 2 Hosts (`8/8` GUI cells, `4395b4b` & `f10507f`)** | **8 / 8 LIVE GUI PASS** | **#16 Antigravity Desktop `2.40.0`** (`4395b4b`, `safe_to_suggest_shared_write: true` in `f10507f`), **#17 Codex Desktop `26.1209.41427`** Codex view ONLY (`4395b4b`, concurrent A/B reverse-order, `safe_to_suggest_shared_write: false` kept), **#18 DeepSeek Harness Desktop `0.3.0-rc.1`** (`4395b4b`, pure Connectors UI, zero manual `cordis.patch.yml` edits, UI hints updated in `f10507f`), **#19 Claude Desktop `18.19841.1`** policy v2 (`f10507f`, `0->1->0->1->0`, `+7.5s` offline late-reply + new-chat `get_result` recovery, both negative probes denied; `Claude Code` concurrency `DEFERRED BY USER`; Artifact `full-access` residual risk documented). |

---

## 1. Master Issue Ledger (`#4` – `#20`)

| Issue | Scope | Integration Commit(s) | Automated / Code Status | Live Verification Status | Verification Report |
|---|---|---|---|---|---|
| **#4** | Host adapter isolation & CLI/MCP routing parity | `fb8e2de` (`9866c41`) | **PASS** (`test_routing_contract` `9/9`, `test_contracts` `6/6`) | Covered by all live CLI/GUI runs | — |
| **#5** | DeepSeek CLI (`dsh`) feasibility on `herdr` & `hc` | `fd5207f` (`b56ff27`) | **PASS** (prohibits pane-input, establishes ACP path) | Superseded & proven live in `#15` | [issue-5-dsh-feasibility.md](./issue-5-dsh-feasibility.md) |
| **#6** | Resident Rust daemon & shared session-scoped roster | `b7248a1` (`b47756b`..`4acd412`), `8ad7071` (`MF-04`/`MF-05`/`MF-10`/`MF-14`/`MF-16`) | **PASS** (`daemon_integration` `4/4`, `test_daemon` `6/6`) | **PASS** (resident production daemons across all Phase B/C runs) | — |
| **#7** | Cards & directed notices via resident daemon | `cd004a8` (`752e5b2`..`88c6eba`) | **PASS** (`card_tell_integration` `3/3`, `test_herdr` `8/8`, `test_hc` `6/6`) | **PASS** (Chinese cards & `--doing ""` verified live in `Herdr.app 0.1.21`) | — |
| **#8** | Persistent ask/reply & atomic verification | `84b2419` (`0817afc`), `f090006` (`MF-08`/`MF-09`/`MF-11`/`MF-12`/`MF-13`/`MF-15`) | **PASS** (`ask_reply_integration` `8/8`, `patmat-store` `14/14`) | **PASS** (verified across all live CLI & 8/8 Desktop runs) | — |
| **#9** | Bounded wait, historical result query & Rust MCP stdio server | `db2050d` (`3f49872`), `f090006` (`#113` flake fix), `4395b4b` | **PASS** (`wait_result_integration` `6/6`, `test_mcp` `7/7`) | **PASS** (strict S4 `0->1->0` & Claude Desktop reconnect `get_result`) | — |
| **#10** | Sub-agent `spawn` & `dismiss` via resident daemon | `fd5f920` (`82076fd`), `f090006` (`MF-04`/`MF-06`/`MF-15`/`MF-19`) | **PASS** (`spawn_dismiss_integration` `5/5`, `test_spawn_dismiss` `9/9`) | **PASS** (verified live in `Herdr.app 0.1.21` GUI `t21` spawn/peek/dismiss) | — |
| **#11** | Management entry Q&A, Touch ID pairing & Desktop MCP base | `71e1224`, `4e98d5e`, `1e4ddef`, `ba1ffaa` (`MF-02`/`MF-03`/`MF-18`) | **PASS** (`management_integration` `12/12`) | **PASS** (all 4 Desktops paired via live human Touch ID; live `revoke` Touch ID covered via isolated daemon tests) | — |
| **#12** | Layered `doctor` diagnostics & CLI/MCP parity | `aa16bd7` (`1351ef8`), `d4bbfc1` (`MF-19`/`MF-20`/`MF-23`) | **PASS** (`doctor_integration` `3/3`, `test_install` `9/9`, `test_install_sh` `3/3`) | **PASS** (`doctor --json --no-start` & live `cards_mod` flip verified) | — |
| **#13** | Codex CLI (`codex 0.177.3`) real selftest & `Herdr.app` GUI | `ffd9ddd`, `9a97f0c`, `b9d320c`, `4395b4b` | **PASS** (`selftest_integration` `14/14`) | **PASS** (`4/4 + 4/4` strict S1–S4 on `4395b4b` + `Herdr.app 0.1.21` GUI PASS) | [issue-13-codex-selftest.md](./issue-13-codex-selftest.md) |
| **#14** | Other CLIs (`agy 1.5.30`, `claude 2.1.346`, `grok 1.0.112`) | `4b816a3`, `8ad7071` (`MF-21`/`MF-22`), `4395b4b` | **PASS** (offline selftest & guard tests) | **`agy` BLOCKED/UNVERIFIED** (expected fail-closed exit `13` on `4395b4b`); **`claude` & `grok` DEFERRED BY USER** | [issue-14-other-clis.md](./issue-14-other-clis.md) |
| **#15** | DeepSeek CLI (`dsh 0.2.2-rc.5`) Daemon-held ACP stdio adapter | `054394a`, `d4bbfc1` (`MF-01`/`MF-17`), `9a97f0c`, `cfff25c`, `4395b4b`, `f362158` | **PASS** (`dsh_acp_integration` `16/16`) | **PASS** (`4/4 + 4/4` strict S1–S4 on `4395b4b`, `pane_input_writes=0`, zero-cred exit `13`, `Herdr.app` exclusion; `spawn dsh` disabled exit `12`) | [issue-15-dsh-cli.md](./issue-15-dsh-cli.md) |
| **#16** | Antigravity Desktop (`antigravity-desktop`, `2.40.0`) | `fbe30f3`, `ba1ffaa`, `f10507f` (`c977a1b`) | **PASS** (`desktop_antigravity` `4/4`) | **PASS** (`4395b4b` live 2-host GUI + `language_server` provenance + real `agy` denial + `1->0`; `safe_to_suggest_shared_write: true` in `f10507f`) | [issue-16-antigravity-desktop.md](./issue-16-antigravity-desktop.md) |
| **#17** | Codex Desktop (`codex-desktop`, `26.1209.41427`, Codex view ONLY) | `386d32e`, `918feee` (`2a8b52b`), `f10507f` | **PASS** (`desktop_codex` `6/6`) | **PASS** (`4395b4b` live 2-host GUI, 2-hop provenance `1->3->0`, concurrent A/B reverse-order, real `codex` CLI `auth_denied`; `safe_to_suggest_shared_write: false` kept) | [issue-17-codex-desktop.md](./issue-17-codex-desktop.md) |
| **#18** | DeepSeek Harness Desktop (`deepseek-desktop`, `0.3.0-rc.1`) | `ad782c3`, `f10507f` (`c977a1b`) | **PASS** (`desktop_deepseek` `4/4`) | **PASS** (`4395b4b` live 2-host non-`dsh` GUI, pure Connectors UI, zero manual `cordis.patch.yml` edits, toggle `1->0` + UI delete SHA-256 restore) | [issue-18-deepseek-desktop.md](./issue-18-deepseek-desktop.md) |
| **#19** | Claude Desktop (`claude-desktop`, `18.19841.1`, policy v2) | `c40f5aa`, `f10507f` (`c977a1b`) | **PASS** (`desktop_claude` `6/6`) | **PASS** (`f10507f` live 2-host GUI, 1-hop `disclaimer` provenance, `0->1->0->1->0`, `+7.5s` offline late-reply + reconnect `get_result`, both negative probes denied; `Claude Code` `DEFERRED BY USER`; Artifact `full-access` residual risk documented) | [issue-19-claude-desktop.md](./issue-19-claude-desktop.md) |
| **#20** | Phase 1 unified acceptance suite & master verification ledger | `f1477f2` (`56933c3`), `docs-live-evidence` | **PASS** (`phase1_acceptance` `3/3`, `/bin/bash tests/run.sh` PASS) | **ACCEPTED WITH EXPLICIT DEFERRALS & RESIDUAL RISKS** (this ledger) | [issue-20-phase1-acceptance.md](./issue-20-phase1-acceptance.md) |

---

## 2. Offline Deterministic Verification (`f362158`, Zero Paid Model Calls)

Executed `/bin/bash tests/run.sh` directly on `fix-delta-review@f362158c2ab737483b34047cebf95ad032dac941` (Bash `3.2.57(1)-release`, `ALL TESTS PASSED.`):

| Suite / Target | Passed | Failed | Notes |
|---|---:|---:|---|
| **Rust default workspace (`cargo test --workspace --locked`)** | **160** | **0** | `patmat` lib `29`, `patmat-rs` bin `64`, `patmat-core` `33`, `patmat-host` `10`, `patmat-proto` `10`, `patmat-store` `14` |
| **Rust `--all-features` (`cargo test --workspace --all-features --locked`)** | **254** | **0** | Unit `160` + integration `94`: `ask_reply` `8`, `card_tell` `3`, `daemon` `4`, `desktop_antigravity` `4`, `desktop_claude` `6`, `desktop_codex` `6`, `desktop_deepseek` `4`, `doctor` `3`, `dsh_acp` `16`, `management` `12`, `phase1_acceptance` `3`, `selftest` `14`, `spawn_dismiss` `5`, `wait_result` `6` |
| **Bash contract suites (`9/9`)** | **63** | **0** | `test_contracts` `6`, `test_daemon` `6`, `test_hc` `6`, `test_herdr` `8`, `test_install` `9`, `test_install_sh` `3` (incl. real checkout release build path), `test_mcp` `7`, `test_routing_contract` `9`, `test_spawn_dismiss` `9` |
| **Static lints** | **PASS** | **0** | `bash -n`, Bash 3.2/`set -u`, CLI/MCP sync, `hc`/`main.js` parity, markdown links. *(Caveat: `shellcheck` is not installed locally.)* |

---

## 3. 4-Slice Blind Code Review, Final Delta Review & Codex Adjudication Convergence

- **Blind Code Review (`4b816a35` → `d4bbfc1c` → `8ad70711`)**: Independent 4-slice read-only review (`rev-host-id`, `rev-store-tx`, `rev-mgmt-desk`, `rev-dsh-diag` + `reviewer`) identified `23` Spec-Axis MUST-FIX items (`MF-01`–`MF-23`, `0` Standards-Axis hard violations) plus CI flake `#113` (`wait_result_integration.rs:599`). All **`23 / 23` MUST-FIX items + `#113` CI flake** were fixed and independently verified **RESOLVED (`0` remaining, `0` new)** on `8ad70711ddf106e74e618005881155775ec49b40`.
- **Post-Review Live-Acceptance Hardening (`8ad7071` → `f10507f`)**:
  - `918feee` (`2a8b52b`): Ordered 2-hop Codex Desktop launcher provenance & `KERN_PROCARGS2` argv verification (`#17`).
  - `9a97f0c` (`6fe7a71`): Read-only in-memory Cordis FD-3 `dsh` existing-auth, ACP Flash model selection, and 2-stage S3 HOLD/RELEASE (Codex Ruling `#184`).
  - `a6cce2f` (`9a3c5a9`): macOS `FD_CLOEXEC` parallel fork race fix in EOF probe test.
  - `b9d320c` / `cfff25c`: Async `dsh` ACP queue (B1–B4), wrap-resilient `codex × herdr` S3-A receipt matcher, and `agy` shared-config guard (Codex Ruling `#205`).
  - `4395b4b` (`6237435`): Strict 2-stage S4 waiter cancellation (`0 -> 1 -> 0` for `codex` & `dsh`, zero fallback) and recursive `agy` `userSettings.*` shared-config guard (Codex Ruling `#221`).
  - `f10507f` (`c977a1b`): Claude Desktop policy v2 (`Contents/Helpers/disclaimer --pgroup`, exact 8-arg + peer binding, bare Mach-O CDHash check, `allow_direct_launch=false`), Antigravity `safe_to_suggest_shared_write: true`, Codex `safe_to_suggest_shared_write: false` + doc alignment, and DeepSeek `0.3.0-rc.1` Connectors UI guidance (Codex Ruling `#234`).
- **Final Delta Code Review Closure (`8ad7071..f10507f` → `f362158`)**: Independent read-only delta review (`reviewer-2`) flagged `3` MUST-FIX items (`MF-D1` `KERN_PROCARGS2` exact XNU 64-bit pointer-aligned `argv[0]` + empty-`argv[0]` fail-closed rejection; `MF-D2` `screen_contains_delivered_reply` UTF-8 char-boundary safety & prompt-echo rejection; `MF-D3` unconditional `dsh` ACP session/credential teardown under `--keep-on-fail` + RAII `Drop`) and `5` SHOULD-FIX hardening items (`SF-D1`–`SF-D5`). All **`3 / 3` MUST-FIX + `5 / 5` SHOULD-FIX** items were resolved with native macOS/unit/integration regressions in **`f362158`** and independently re-reviewed **PASS (`0` remaining MUST-FIX, `0` regressions)**, bringing offline verification to **`254 / 254` Rust (`--all-features`) + `63 / 63` Bash**.

---

## 4. Live 5 CLIs × 2 Hosts Matrix (`4395b4b`, Daemon `d_e2adecf3…`)

| # | Client (Version) | Host (Surface) | Rev | Run ID / Nonce | Verdict (Exit) | Key Evidence | Cleanup |
|---|---|---|---|---|---|---|---|
| 1 | `codex` (`0.177.3`) | `herdr 0.9.5` (isolated headless) | `4395b4b` | `st_9b764444…` / `107ac57c35db02b8` | **PASS (`4/4`, exit `0`)** | `patmat_mcp`, `delivery_unknown` wrap-resilient receipt, strict S3 reverse order, strict S4 `ObservePendingWait` `0->1->0` (zero fallback) | `4/4` clean |
| 2 | `codex` (`0.177.3`) | `hc 0.1.23` (isolated `herdr-core`) | `4395b4b` | `st_9b764444…` / `5244db8eb5e1eafe` | **PASS (`4/4`, exit `0`)** | `patmat_mcp`, `delivered`, strict S3 reverse order, strict S4 `ordinary_get_result` `0->1->0` (zero fallback) | `4/4` clean |
| 3 | `dsh` (`0.2.2-rc.5`) | `herdr 0.9.5` (isolated headless) | `4395b4b` | `st_c3fe72a2…` / `2d9235842c8efb9e` | **PASS (`4/4`, exit `0`)** | Read-only Cordis FD-3, `deepseek-flash` ×3, `acp_deliveries=10`, `pane_input_writes=0`, strict S3 reverse order, strict S4 `dsh_get_result` `0->1->0`; zero-cred probe `st_de840e71` exit `13` PASS; `spawn dsh` disabled exit `12` | `4/4` clean |
| 4 | `dsh` (`0.2.2-rc.5`) | `hc 0.1.23` (isolated `herdr-core`) | `4395b4b` | `st_c3fe72a2…` / `5ffaac3b2dfdca4f` | **PASS (`4/4`, exit `0`)** | Read-only Cordis FD-3, `deepseek-flash` ×3, `acp_deliveries=10` (`20` cum.), `pane_input_writes=0`, strict S3 reverse order, strict S4 `dsh_get_result` `0->1->0`; zero-cred probe `st_de840e71` exit `13` PASS; `spawn dsh` disabled exit `12` | `4/4` clean |
| 5 | `agy` (`1.5.30`) | `herdr 0.9.5` | `4395b4b` | `st_b6ceeb46…` / `2a12b9059afd81f0` | **`BLOCKED / UNVERIFIED` (expected fail-closed, exit `13`)** | Blocked in `107 ms` (`created=0`, 0 paid calls) citing all 4 unsafe `userSettings.*` keys (`permissionPreset=TURBO`, `nonWorkspaceFileAccessPolicy=ALLOW`, `autoExecutionPolicy=EAGER`, `enableTerminalSandbox=false`) in `~/.gemini/config/config.json`. *(Earlier `st_c97cae58` 4/4 retained strictly as historical functional evidence only, NOT a live pass.)* | `0/0` clean |
| 6 | `agy` (`1.5.30`) | `hc 0.1.23` | `4395b4b` | `st_b6ceeb46…` / `6370dbc30d067185` | **`BLOCKED / UNVERIFIED` (expected fail-closed, exit `13`)** | Identical fail-closed preflight block in `126 ms` (`created=0`, 0 paid calls). *(Earlier `st_c97cae58` 4/4 retained strictly as historical functional evidence only, NOT a live pass.)* | `0/0` clean |
| 7–8 | `claude` (`2.1.346`) | `herdr 0.9.5` & `hc 0.1.23` | Deferred | N/A *(historical `#14`: `st_a8cac51e`)* | **`DEFERRED BY USER`** | Explicitly skipped in final Phase B/C acceptance (0 runs, 0 spend; prior `#14` probe hit billing past-due block) | N/A |
| 9–10 | `grok` (`1.0.112`) | `herdr 0.9.5` & `hc 0.1.23` | Deferred | N/A *(historical `#14`: `st_3edb0c53`/`st_57725937`)* | **`DEFERRED BY USER`** | Explicitly skipped in final Phase B/C acceptance (0 runs, 0 spend; prior `#14` probes hit SuperGrok quota block + TUI 3-line collapse) | N/A |

---

## 5. Live `Herdr.app 0.1.21` GUI Verification (`a6cce2f`)

Verified live against running `Herdr.app 0.1.21` (PID `82087`) and default `herdr-core` (`hc 0.1.23`, PID `23039`) inside isolated unfocused space `pm-gui-verify` (`sp63d67b94fd5083675b2a918143d7336d`) — **8 / 8 checks PASS**:
1. Hot-swapped candidate `mods/patmat/main.js` without restarting `Herdr.app`: `herdr-app check` PASS, `doctor --no-start` `cards_mod` flipped to `pass`, floating `pat&mat` overlay rendered with `"errors": []`.
2. Parity across `herdr-app ls`, `hc ls`, `patmat who`, native `Agents` sidebar, and `pat&mat` floating overlay for live `codex 0.177.3` terminals `t1z` & `t20`.
3. Chinese cards (`中文测试`/`测试乙`) & `--doing ""` clear reflected accurately in metadata and live frames.
4. Live `ask`/`reply`/`result` (`gui-alpha-00d5c353…`, `GUI-REPLY-TOK-2240`) with live status transitions (`Idle -> Working -> Done`) in sidebar and overlay dots.
5. Parent-child `spawn`/`dismiss` (`t21` `gui-child` / `子代理`) nested in both sidebar and overlay and cleanly dismissed.
6. `pane.focus` & `terminal.peek` verified for pane-less sub-agent `t21`.
7. Background `dsh acp` (`t22`, `foreground=node`, `reported=false`) cleanly excluded by `patmat who`, native sidebar, and `mods/patmat/main.js` (`KNOWN_AGENT_RE`).
8. Plain-shell `/exit` (`t20` -> `zsh`) cleanly excluded despite sticky `reported=true`; stale `ask` rejected with exit `5`; reverse-order teardown restored `mods/patmat/{main.js,mod.json}` to exact original SHA-256.

---

## 6. Live 4 Desktops × 2 Hosts Matrix (`8 / 8` Live GUI Cells PASS)

All 4 Desktop clients were paired via real human Touch ID and verified live against isolated targets on BOTH `herdr 0.9.5` and `Herdr.app 0.1.21` / `hc 0.1.23`, with strictly 3 exposed tools (`list_agents`, `ask_agent`, `get_result`), `pane_id=null`/`session_id=null`, honest `herdr` `delivery_unknown` handling (zero silent resends), and exact pre/post config SHA-256 restoration:

| Issue | Desktop Client (Version) | Live Rev | Live Launcher Provenance | `herdr 0.9.5` Live GUI | `Herdr.app 0.1.21` / `hc` Live GUI | Negative Boundary Proof | Disable / Lifecycle & Policy Note |
|---|---|---|---|---|---|---|---|
| **#16** | **Antigravity Desktop** `2.40.0` (`antigravity-desktop`) | `4395b4b` (+ `f10507f`) | **PASS** — 1-hop `language_server -> Antigravity` (`1 active`) | **PASS** (`mgr-9d2854eb…`, `get_result` OK) | **PASS** (`mgr-df014a87…`, `get_result` OK) | **PASS** — real `agy 1.5.30` shared-config (`NONE`/0 tools, `auth_denied`) & shell (`[]`/`auth_denied`) | Disable `1 -> 0` PASS; `safe_to_suggest_shared_write: true` in `f10507f` (suggestion only) |
| **#17** | **Codex Desktop** `26.1209.41427` (**Codex view ONLY**, `codex-desktop`) | `4395b4b` | **PASS** — 2-hop `[CodexCLI app-server -> Aperitif NodeService] -> ChatGPT` (`1->3->0`) | **PASS** (Thread B `mgr-b27bf6b5…`, concurrent reverse-order) | **PASS** (Thread A `mgr-08346183…`, held while B replied, then `get_result`) | **PASS** — real `codex 0.177.3` CLI (`NONE_CODEX_CLI` + `auth_denied`) & shell (`[]`/`auth_denied`) | Disable `3 -> 0` PASS; **`safe_to_suggest_shared_write: false` KEPT** (ChatGPT Work unprobed) |
| **#18** | **DeepSeek Harness Desktop** `0.3.0-rc.1` (`deepseek-desktop`) | `4395b4b` (+ `f10507f`) | **PASS** — `dsh-desktop-host -> DeepSeek Harness` (`1 active`) | **PASS** (non-`dsh` `mgr-94e3219b…`, `get_result` OK) | **PASS** (non-`dsh` `mgr-fde52d74…`, `get_result` OK) | **PASS** — direct shell (`[]`/`auth_denied`) | Pure Connectors UI, zero manual `cordis.patch.yml` edits; toggle OFF `1 -> 0` live + UI delete exact SHA-256 restore |
| **#19** | **Claude Desktop** `18.19841.1` (policy v2, `claude-desktop`) | `f10507f` | **PASS** — 1-hop `disclaimer --pgroup -- <patmat-rs> ... -> Claude` (`0->1->0->1->0`) | **PASS** (`mgr-e675c01e…`, `get_result` OK) | **PASS** (`mgr-cdc70d4f…` + offline `+7.5s` late reply `mgr-3cca6e98…` recovered in Chat 2 preserving original `from` conn) | **PASS** — BOTH `direct shell` AND `shell via disclaimer` denied (`[]`/`auth_denied`, exit `9`) | `0->1->0->1->0` PASS; `Claude Code` concurrency **`DEFERRED BY USER`**; Artifact `full-access` `disclaimer` residual risk documented |

---

## 7. Explicit Caveats, Deferrals & Residual Risks

1. **`agy 1.5.30` CLI fail-closed block (`BLOCKED / UNVERIFIED`, exit `13`)**: User's `~/.gemini/config/config.json` sets 4 unsafe `userSettings.*` overrides (`TURBO`, `ALLOW`, `EAGER`, `enableTerminalSandbox=false`) not proven neutralized by `--settings`. `patmat selftest --client agy` properly fails closed with `created=0` and zero paid calls; earlier `st_c97cae58` (`4/4 + 4/4`) is historical functional evidence only, NOT a live pass.
2. **`claude` (`2.1.346`) & `grok` (`1.0.112`) CLIs (`DEFERRED BY USER`)**: Deferred per explicit user instruction (including concurrent `Claude Code` CLI sender separation under `#19`); zero runs and zero spend during final Phase B/C acceptance.
3. **Live `patmat manage revoke` Touch ID tap & `#16`–`#18` live disconnect/late-reply sub-checks**: Online revocation (`credential_revoked`, immediate open-session invalidation, credential deletion, and history preservation) is thoroughly verified via isolated daemon tests across all 4 desktop suites (`desktop_*` `20/20` + `management_integration` `12/12`), rather than re-triggering live Touch ID revoke taps in Phase C. Full live disconnect -> offline `+7.5s` late reply -> reconnect new-chat `get_result` recovery was verified live on `#19` Claude Desktop and via isolated daemon tests for `#16`–`#18`.
4. **Local `shellcheck` absence**: `shellcheck` is not installed in the local macOS environment; `/bin/bash tests/run.sh` ran `bash -n`, Bash 3.2/`set -u` static lints, and all `63/63` Bash contract tests cleanly.
5. **`patmat spawn dsh` permanently disabled in Phase 1 (`client_unsupported`, exit `12`)**: Although `dsh 0.2.2-rc.5` passed live ACP selftest (`4/4 + 4/4`, `pane_input_writes=0`), production `spawn dsh` and ordinary MCP `spawn.kind.enum` remain disabled (exit `12`) and plain pane-input delivery remains permanently forbidden.
6. **Codex Desktop `safe_to_suggest_shared_write: false` retained**: `ChatGPT.app` launches `codex app-server` app-wide; because ChatGPT Work was intentionally not probed, `codex.rs` keeps `safe_to_suggest_shared_write: false` per Codex Ruling `#234`.
7. **Claude Desktop Artifact `full-access` `disclaimer` residual risk (Codex Ruling `#234`)**: Static inspection of `Claude.app/Contents/Resources/app.asar` confirmed Artifact App `childProcess.spawn` under user-granted `full-access` also invokes `Contents/Helpers/disclaimer --pgroup`, making it indistinguishable by process chain + argv alone from the MCP launcher. Mitigation relies on not granting untrusted Artifacts `full-access`, strict 8-arg + peer executable binding, `allow_direct_launch=false`, and the read-only/Q&A-only 3-tool management surface until upstream provides an MCP-exclusive origin boundary.

---

## 8. Final Workspace Hygiene & Dotfile Integrity Summary

- All monitored user dotfiles across Phase B/C (`~/.codex/config.toml`, `~/.gemini/config/{config,mcp_config}.json`, `~/.gemini/antigravity-cli/settings.json`, `~/.dsh/.credentials.yaml`, `~/.dsh/profiles/{desktop,web}/*`, `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.config/herdr-app/mods/patmat/{main.js,mod.json}`, and `~/.local/bin/patmat`) were verified SHA-256 identical before and after testing (with `~/.claude.json` never edited by our runs and confirmed free of `patmat-manage`).
- Live `herdr` `default` session, `Herdr.app` PID `82087`, and default `herdr-core` PID `23039` remained untouched after every teardown; zero stray selftest/desktop processes or temp directories leaked.
- `main` (`a0e60b6`) remains untouched; `GLOSSARY.md`, `docs/adr/`, and `docs/specs/` are not committed on `phase1-integration`.
