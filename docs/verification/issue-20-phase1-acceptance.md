# Issue #20 · Phase 1 Unified Cross-Verification & Acceptance Report (`[17] 第一期总验收`)

> **Candidate Revision**: `d4bbfc1cca73e2aeab5e39b7774023f3a4c9a225` (`phase1-integration` tip) + `ticket-20` (`crates/patmat/tests/phase1_acceptance.rs` & this report)
> **Patmat / Daemon Version**: `0.1.0` (`proto=1`, `schema=1`, live refresh `daemon_id=d_339934563c72b1571916569d82ac55e8`)
> **Hosts Verified**: `herdr 0.9.5` (isolated headless session) & `hc 0.1.23` (isolated `herdr-core` backend; **`Herdr.app` GUI not running — GUI surface `UNVERIFIED`**)
> **Verification Date**: `2026-12-13`
> **Safety & Honesty Boundaries**:
> - Zero GUI automation (`cmux-cua`, AppleScript/Accessibility), zero Desktop app launches/restarts, zero Touch ID / LocalAuthentication triggers, zero modifications to user dotfiles or `~/.local/bin/patmat`, zero touches to live user `herdr` `default` session or default `herdr-core` (PID `23039`).
> - Zero paid model calls in conventional CI (`/bin/bash tests/run.sh`, `cargo test`).
> - `ISOLATED MCP PASS` and `OFFLINE PASS` **never** substitute for real client or real Desktop GUI / Touch ID acceptance; one client's pass **never** substitutes for another client or host.

---

## Overall Verdict: `PENDING HUMAN ACCEPTANCE`

**Phase 1 is NOT yet fully accepted (`PENDING HUMAN ACCEPTANCE`).**

| Acceptance Axis | Exact Status on `d4bbfc1` | Breakdown |
|---|---|---|
| **Offline Deterministic Verification (CI)** | **PASS** | Rust default `127/127`, Rust `--all-features` `201/201` (incl. new unified `phase1_acceptance` `3/3`), Bash contract suites `63/63` (`9/9`), `cargo fmt --check` PASS, `cargo clippy` default & `--all-features` `-D warnings` PASS, `--release` build PASS, 0 paid model calls |
| **Live 5 CLIs × 2 Hosts (10 combos)** | **3 PASS / 1 FAIL / 6 UNVERIFIED-or-BLOCKED** | **PASS (3)**: `codex × herdr`, `codex × hc` (backend), `agy × herdr` (`patmat_cli`, post-MF-21 `request-review`).<br>**FAIL (1)**: `agy × hc` (backend) — S1/S2/S4 PASS, zero cross-wire, but S3 reproducibly replied `["selftest-a", "selftest-b"]` (post-MF-22 strict `reply_order_not_reversed`).<br>**UNVERIFIED / BLOCKED (6)**: `dsh × {herdr, hc}` (`authentication_unavailable`, ACP+MCP+binding probe PASS, `spawn dsh` stays disabled); `claude × {herdr, hc}` (subscription payment past due, carried from `#14`); `grok × {herdr, hc}` (SuperGrok free-tier quota block + TUI 3-line collapse + Event 2 unobserved, carried from `#14`) |
| **Live 4 Desktops × 2 Hosts (8 combos)** | **0 REAL PASS / 8 UNVERIFIED (all 8 `ISOLATED MCP PASS`)** | All 4 desktop profiles (`antigravity-desktop`, `codex-desktop`, `deepseek-desktop`, `claude-desktop`) pass offline unit + isolated compiled MCP suites (`18/18` across `desktop_*.rs`); live Touch ID pairing, real launcher provenance (`codex-desktop` `CodexCLI.app` provenance flagged `BLOCKED / UNVERIFIED` in `#17`), real GUI roundtrip, and disable/revoke remain **`UNVERIFIED — awaiting human Touch ID & GUI run`** |
| **Herdr.app GUI Surface** | **UNVERIFIED** | `herdr-app status` -> `no Herdr window at ~/.config/herdr-app/herdr-app.sock: Connection refused (os error 61)`; all `hc` passes cover `hc 0.1.23` (`herdr-core` backend) only |
| **Code Review Convergence Note** | **21/23 MUST-FIX closed on `d4bbfc1`** | Per parallel re-review (board `#167`/`#168`), 2 remaining partial review items (`MF-10` `who.rs`/`dsh/lifecycle.rs` reconcile lock & `MF-21` `agy` inherited-config widening + wrapper ID scope) are being closed on `fix-last-2` before final merge |

---

## 1. Offline Deterministic Verification (Exact Revision `d4bbfc1` + `ticket-20`)

### 1.1 Commands & Exact Counts (Zero Paid Model Calls)

| Check Command | Result | Exact Counts / Notes |
|---|---|---|
| `cargo fmt --all -- --check` | **PASS** | Zero formatting diffs |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | **PASS** | 0 warnings |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | **PASS** | 0 warnings |
| `cargo build --locked --release --package patmat --bin patmat-rs` | **PASS** | Release binary built cleanly from `d4bbfc1` |
| `cargo test --workspace --locked` | **PASS** | **127 passed, 0 failed** (`patmat` lib `24`, `patmat-rs` bin `37`, `patmat-core` `33`, `patmat-host` `10`, `patmat-proto` `10`, `patmat-store` `13`) |
| `cargo test --workspace --all-features --locked` | **PASS** | **201 passed, 0 failed** (details below, incl. `phase1_acceptance` `3/3`) |
| `/bin/bash tests/run.sh` | **PASS** | `ALL TESTS PASSED.` — Bash `3.2.57`, Rust default `127/127`, Rust `--all-features` `201/201`, and **63/63** Bash contract tests across **9/9** suites (`test_contracts` `6`, `test_daemon` `6`, `test_hc` `6`, `test_herdr` `8`, `test_install` `9`, `test_install_sh` `3`, `test_mcp` `7`, `test_routing_contract` `9`, `test_spawn_dismiss` `9`) |

### 1.2 Per-Target Rust `--all-features` Breakdown (`201 passed, 0 failed`)

| Crate / Integration Target | Passed | Failed | Scope Covered |
|---|---:|---:|---|
| `patmat` (`src/lib.rs`) | 24 | 0 | Desktop profiles (`antigravity`, `codex`, `deepseek`, `claude`), provenance, registration, P0-C conversation keys |
| `patmat-rs` (`src/main.rs`) | 37 | 0 | CLI, daemon state/drain, `dsh` ACP/binding/lifecycle, `doctor`, `manage`, `selftest` (incl. MF-21/MF-22), `paths`, `sys` |
| `patmat-core` | 33 | 0 | Identity/shell classification, addressing, envelope escaping/80-scalar summary, evidence, error taxonomy |
| `patmat-host` | 10 | 0 | `herdr` & `hc` adapters, Codex `agent_session` conflict checks, subprocess isolation |
| `patmat-proto` | 10 | 0 | JSON-RPC 2.0 framing, bounds, method/tool registry |
| `patmat-store` | 13 | 0 | SQLite WAL migrations, backup, transactional asks/replies/notifications/spawns/expiry tombstones |
| `tests/ask_reply_integration.rs` | 8 | 0 | `#8` ask persistence, reply validation, concurrency, refusal, store/notification failures |
| `tests/card_tell_integration.rs` | 3 | 0 | `#7` Chinese cards, rename continuity, `tell` isolation, `delivery_unknown` |
| `tests/daemon_integration.rs` | 4 | 0 | `#6` 32-client concurrent cold-start, single daemon, client exit durability |
| `tests/desktop_antigravity.rs` | 4 | 0 | `#16` isolated Antigravity Desktop MCP, `language_server` provenance, `agy` non-escalation |
| `tests/desktop_claude.rs` | 5 | 0 | `#19` isolated Claude Desktop MCP, disconnect/reconnect, Claude Code separation, revocation |
| `tests/desktop_codex.rs` | 5 | 0 | `#17` isolated Codex Desktop MCP, concurrent A/B reverse-order, unsigned bundled CLI rejection |
| `tests/desktop_deepseek.rs` | 4 | 0 | `#18` isolated DeepSeek Desktop MCP, Settings UI registration, CLI/node rejection, rotation |
| `tests/doctor_integration.rs` | 3 | 0 | `#12` passive `--no-start`, layered checks, `delivery_unknown`, CLI/MCP parity |
| `tests/dsh_acp_integration.rs` | 5 | 0 | `#15` `dsh --profile acp` nested MCP non-deadlock, `herdr`/`hc` binding, `SIGKILL`, permission/EOF, zero pane writes |
| `tests/management_integration.rs` | 12 | 0 | `#11` explicit `patmat manage` CLI, desktop pairing/revocation, auth denial, anti-escalation |
| `tests/phase1_acceptance.rs` | **3** | **0** | **`#20` unified same-version cross-verification suite** (details in §1.3) |
| `tests/selftest_integration.rs` | 7 | 0 | `#13`/`#14`/`#15` offline selftest contract, Event 1/Event 2, wrapper scoping, auth flags |
| `tests/spawn_dismiss_integration.rs` | 5 | 0 | `#10` creator-instance ownership, parent isolation, working-child protection |
| `tests/wait_result_integration.rs` | 6 | 0 | `#9` early/late/post-timeout replies, wait cancel, daemon restart, non-blocking Rust MCP |

### 1.3 Unified Same-Version Acceptance Suite (`crates/patmat/tests/phase1_acceptance.rs`)

Three end-to-end tests compiled against `d4bbfc1` (real `patmat-rs` binary, isolated SQLite daemon, mock `herdr`/`hc` hosts, real `dsh-bridge` + Node fake ACP peer):

1. `phase1_concurrent_multi_client_daemon_sharing_ordering_and_validation`:
   - Ordinary CLI + ordinary MCP (`herdr/alpha/web@w1:p1`, `db@w1:p2`, `qa@w1:p3`; `hc/app/ops@t1`), explicit `patmat manage` CLI, paired `claude-desktop` MCP (full `VerifiedChain`), and a host-bound `dsh --profile acp` peer (`dsh-acp@w1:p4`, `pane_input_writes == 0`) all share ONE `daemon_id`.
   - Ordinary peer asks `dsh-acp` via ACP -> real mounted ordinary `patmat-rs mcp` child replies -> `result --wait` retrieves token with zero pane-input writes.
   - Parallel asks from ordinary MCP, `patmat manage` CLI, and paired Desktop MCP across `herdr` and `hc`; recipient renamed `db` -> `db-primary` mid-flight (preserving incarnation); reverse/out-of-order replies delivered with zero cross-wire and auto-summary (`subject_source="summary"`).
   - Rejections verified: `unknown_id` (exit `5`), `legacy_unlinked` 6-hex ID (exit `5`, 0 deliveries), `not_recipient` impersonation (exit `9`, zero body leak), `target_mismatch` (exit `9`), 4-thread barrier duplicate reply race (strictly 1 winner exit `0` + 3 `already_answered` exit `11`), `--refuse` as final non-accepted answer (`kind="refusal"`, `answer="answered"`, `acceptance="unverified"`, subsequent reply -> exit `11`), and same-name incarnation replacement -> `stale_instance` (exit `9`).
2. `phase1_timeout_disconnect_notification_failure_unknown_restart_and_partial_outage`:
   - `ask --wait 1` times out (exit `8`, `wait_timeout`) without cancelling ask (`active_waiters -> 0`), late reply readable.
   - Paired Desktop MCP killed mid-`get_result{wait_seconds: 30}` (`active_waiters: 1 -> 0`), late reply committed while offline, reconnected Desktop MCP recovers by both original `ask_id` and `operation_id`.
   - Requester pane blocked during reply -> reply commits exit `0` with `notification="failed"` + warning, answer readable.
   - `stalled_advance` -> `delivery_unknown` (exit `7`), strictly 1 delivery attempt (zero auto-redispatch), late reply preserves `delivery="unknown"`, `answer="answered"`, `acceptance="unverified"`.
   - Full daemon stop + restart -> new `daemon_id`, all 4 saved answers readable intact, **0 duplicate notifications or auto-redispatches**.
   - Partial host outage (`hc` down while `herdr` up) -> `patmat manage who` keeps `herdr` agents visible, reports `hc` in `unavailable_sessions`, and `herdr` asks continue succeeding.
3. `phase1_layered_doctor_and_original_cli_mcp_compatibility`:
   - Plain terminal `doctor --json --no-start` (zero daemon start, `daemon_stopped`, `identity=not_applicable`, `dsh=unsupported`, `login=unknown`, zero paid model calls) vs inside-host `--no-start` (`identity=unknown/would_start_service`) vs active CLI/MCP `doctor` parity (`identity=pass`, matching target).
   - Outside-host MCP (`PATMAT_MANAGE=1` spoof -> `[]`, `not_in_host`), nested host missing `HERDR_PANE_ID` (`[]`, no fallback to `hc`), `hc` `who --json` shell exclusion (`ghost-shell@t9` excluded), Chinese `card` update & `--doing ""` clear, one-way `tell` (zero ask created), and CLI->MCP envelope/ID consistency (`[pat&mat ask <id>]` / `[pat&mat reply <id>]`).

---

## 2. Live 5 CLIs × 2 Hosts Verification Matrix (10 Combinations)

> **Same-version `d4bbfc1` live refreshes executed in `#20`**: `codex × {herdr, hc}`, `agy × {herdr, hc}`, and zero-credential `dsh × {herdr, hc}` were all re-run on the exact `d4bbfc1` `--release` build (post-MF-01/MF-17/MF-21/MF-22).
> **Known billing/quota-blocked CLIs (`claude`, `grok`)**: Per `#20` scope, zero paid calls were re-spent; exact observed `#14` evidence and blockers are carried forward transparently below.

| # | Client (Version) | Host & Verified Surface | Build Rev | Transport / MCP | Run ID & Nonce | Ask ID(s) | First-Reply Location (Event 1) | Independent Re-query Location (Event 2 / Cross-check) | Duration | Status (Exit) | Cleanup |
|---|---|---|---|---|---|---|---|---|---:|---|---|
| 1 | `codex` (`codex-cli 0.177.3`) | `herdr 0.9.5` (isolated headless session) | **`d4bbfc1`** | `patmat_mcp` (`isolated_mcp_configured`) | `st_ca2cdf1f…`<br>`0faca0e3e59ceb79` | S1: `selftest-a-ba99d94e…`<br>S2: `selftest-r-58aa4519…`<br>S3: `selftest-a-17682946…`, `selftest-b-d311d5fc…`<br>S4: `selftest-a-9ee23d7c…` | S1: `…/w1:p1`<br>S2: `…/w1:p3`<br>S3: `…/w1:p1`, `…/w1:p2` (`["selftest-b","selftest-a"]`)<br>S4: `…/w1:p1` | S1: `herdr/patmat-selftest-ca2cdf1f/w1:p1` (client Event 2)<br>S2: `herdr/patmat-selftest-ca2cdf1f/w1:p3` (client Event 2)<br>S3/S4: `daemon_ipc_crosscheck` | `103,596 ms` | **PASS** (`4/4`, exit `0`; `delivery_state=unknown` per Q17/#82) | `4/4` removed, `0` retained, `0` errors |
| 2 | `codex` (`codex-cli 0.177.3`) | `hc 0.1.23` (`herdr-core` backend; **Herdr.app GUI UNVERIFIED**) | **`d4bbfc1`** | `patmat_mcp` (`isolated_mcp_configured`) | `st_ca2cdf1f…`<br>`7d3134047d7ef044` | S1: `selftest-a-1c28421b…`<br>S2: `selftest-r-a9337db9…`<br>S3: `selftest-a-585f915f…`, `selftest-b-302c505a…`<br>S4: `selftest-a-5dc69996…` | S1: `…/t1`<br>S2: `…/t3`<br>S3: `…/t1`, `…/t2` (`["selftest-b","selftest-a"]`)<br>S4: `…/t1` | S1: `hc/patmat-selftest-ca2cdf1f/t1` (client Event 2)<br>S2: `hc/patmat-selftest-ca2cdf1f/t3` (client Event 2)<br>S3/S4: `daemon_ipc_crosscheck` | `115,744 ms` | **PASS (`hc` backend, `4/4`, exit `0`; GUI UNVERIFIED)** | `4/4` removed, `0` retained, `0` errors |
| 3 | `agy` (`1.5.30`) | `herdr 0.9.5` (isolated headless session) | **`d4bbfc1`** | `patmat_cli` (`request-review`; native MCP `unverified_dotfile_freeze`) | `st_1547f99a…`<br>`fb31850e88f6c7b4` | S1: `selftest-a-1b979db9…`<br>S2: `selftest-r-9c72c2b1…`<br>S3: `selftest-a-e4416cde…`, `selftest-b-2d8a463f…`<br>S4: `selftest-a-c30bda90…` | S1: `…/w1:p1`<br>S2: `…/w1:p3`<br>S3: `…/w1:p1`, `…/w1:p2` (`["selftest-b","selftest-a"]`)<br>S4: `…/w1:p1` | S1: `herdr/patmat-selftest-1547f99a/w1:p1` (client Event 2)<br>S2: `herdr/patmat-selftest-1547f99a/w1:p3` (client Event 2)<br>S3/S4: `daemon_ipc_crosscheck` | `99,133 ms` | **PASS** (`4/4`, exit `0`; Ruling `#106` Q1) | `4/4` removed, `0` retained, `0` errors |
| 4 | `agy` (`1.5.30`) | `hc 0.1.23` (`herdr-core` backend; **Herdr.app GUI UNVERIFIED**) | **`d4bbfc1`** | `patmat_cli` (`request-review`; native MCP `unverified_dotfile_freeze`) | `st_1547f99a…` (`f3ae333a6185d46c`) & confirm `st_d1a08638…` (`311b0a25c37c28cd`) | Run 1 S1/S2/S3/S4: `909739bf…`, `bb85fe0c…`, `5da8d14e…`/`2b8f6735…`, `640d7154…`<br>Run 2 S1/S2/S3/S4: `f999a4d1…`, `0e4c88f1…`, `0b777660…`/`d11013c6…`, `59346593…` | S1: `…/t1` PASS<br>S2: `…/t3` PASS<br>S3: `…/t1`, `…/t2` (`["selftest-a","selftest-b"]`, zero cross-wire)<br>S4: `…/t1` PASS | S1: `hc/…/t1` (client Event 2)<br>S2: `hc/…/t3` (client Event 2)<br>S3/S4: `daemon_ipc_crosscheck` | `91,663 ms` / `88,220 ms` | **FAIL (`3/4`, exit `13`)** — S3 `reply_order_not_reversed` under post-MF-22 strict reverse-order check (reproducible on both runs; S1/S2/S4 PASS) | `4/4` removed each run, `0` errors |
| 5 | `dsh` (`0.2.2-rc.5`) | `herdr 0.9.5` (isolated headless session) | **`d4bbfc1`** | `acp_stdio_mcp` (`temporary_home`, zero-cred probe) | `st_3bf57127…`<br>`97bac1fb1ce27ba4` | N/A (ACP probe `acp_session_id=c1204cd5-166a-489b-add5-b0ddf6f33c4f`, `w1:p1`, `pane_input_writes=0`) | N/A (`round_trip_initiate`/`receive` unverified without `DEEPSEEK_API_KEY`) | N/A (`daemon_dsh_acp_probe` PASS) | `3,268 ms` (probe `2,778 ms`) | **UNVERIFIED** (`authentication_unavailable`, exit `13`; ACP+MCP+binding+teardown PASS; `spawn dsh` disabled exit `12`) | `2/2` removed, `0` retained, `0` errors |
| 6 | `dsh` (`0.2.2-rc.5`) | `hc 0.1.23` (`herdr-core` backend; **Herdr.app GUI UNVERIFIED**) | **`d4bbfc1`** | `acp_stdio_mcp` (`temporary_home`, zero-cred probe) | `st_3bf57127…`<br>`cc9e8429ad6a8df7` | N/A (ACP probe `acp_session_id=6e41e81d-9da3-4e44-8a01-cfc20adb9506`, `t1`, `pane_input_writes=0`) | N/A (`round_trip_initiate`/`receive` unverified without `DEEPSEEK_API_KEY`) | N/A (`daemon_dsh_acp_probe` PASS) | `2,058 ms` (probe `1,736 ms`) | **UNVERIFIED** (`authentication_unavailable`, exit `13`; ACP+MCP+binding+teardown PASS; `spawn dsh` disabled exit `12`; GUI UNVERIFIED) | `2/2` removed, `0` retained, `0` errors |
| 7 | `claude` (`2.1.346 (Claude Code)`) | `herdr 0.9.5` (isolated headless session) | `#14` (`ffd9ddd` carried) | `patmat_mcp` (`isolated_mcp_configured`, `trusted_subdirectory`) | `st_a8cac51e…` | None (startup/identity/delivery OK; model blocked on turn 1) | N/A (blocked) | N/A (blocked) | `18,083 ms` | **UNVERIFIED (`blocked`, exit `13`)** — subscription payment past due (`claude.ai/settings/billing`) | `4/4` removed, `0` retained, `0` errors |
| 8 | `claude` (`2.1.346 (Claude Code)`) | `hc 0.1.23` (`herdr-core` backend; **Herdr.app GUI UNVERIFIED**) | `#14` (`ffd9ddd` carried) | `patmat_mcp` (`isolated_mcp_configured`, `trusted_subdirectory`) | `st_a8cac51e…` | None (startup/identity/delivery OK; model blocked on turn 1) | N/A (blocked) | N/A (blocked) | `12,503 ms` | **UNVERIFIED (`blocked`, exit `13`; GUI UNVERIFIED)** — subscription payment past due | `4/4` removed, `0` retained, `0` errors |
| 9 | `grok` (`1.0.112 (87734434fd21)`) | `herdr 0.9.5` (isolated headless session) | `#14` (`4677549` carried) | `patmat_mcp` (`isolated_mcp_configured`, `trusted_subdirectory`) | `st_3edb0c53…` & `st_ffd9f140…` | `st_3edb0c53`: S1 `77984ed5…`, S2 `ad46f748…`, S3 `f1e400b7…`/`fa843b35…`, S4 `b9165394…` | S1 `…/w1:p1`, S2 `…/w1:p3`, S4 `…/w1:p1` PASS; S3-B `missing_window_reply` (3-line TUI collapse) | S1/S2 Event 2 `unverified` (`client_requery_unobserved`); S4 `daemon_ipc_crosscheck` | `187,595 ms` / `159,329 ms` | **FAIL / UNVERIFIED** (exit `13`) — Event 2 unobserved + Grok TUI 3-line collapse + SuperGrok upgrade block | `4/4` removed each run, `0` errors |
| 10 | `grok` (`1.0.112 (87734434fd21)`) | `hc 0.1.23` (`herdr-core` backend; **Herdr.app GUI UNVERIFIED**) | `#14` (`4677549` carried) | `patmat_mcp` (`isolated_mcp_configured`, `trusted_subdirectory`) | `st_57725937…` (earlier `pmst-747524f8`) | Earlier probe S1 `e3bb5db9…`, S2 `9770a6aa…`; `st_57725937` blocked before S1 | N/A (blocked) | N/A (blocked) | `13,552 ms` | **UNVERIFIED (`blocked`, exit `13`; GUI UNVERIFIED)** — `Upgrade to SuperGrok` / `resource-exhausted` free-tier quota block | `4/4` removed, `0` retained, `0` errors |

### Key Live Refresh Findings on `d4bbfc1`

1. **`codex-cli 0.177.3` (8/8 PASS)**: Cleanly passed ALL hardened post-MF-21/MF-22 checks on BOTH `herdr 0.9.5` and `hc 0.1.23` backend — including explicit `--allow-existing-auth`, distinct Event-1 & Event-2 independent client re-queries, and strict S3 reverse order `["selftest-b", "selftest-a"]`. Persisted report: `~/.local/state/patmat/selftest/st_ca2cdf1f154061cc20b1aae54ea125be/report.json` (`0600`).
2. **`agy 1.5.30` under post-MF-21 `"toolPermission": "request-review"`**: Confirmed `request-review` does NOT hang or prompt interactively when `<workspace>/bin/patmat` is in `permissions.allow`! `herdr 0.9.5 × agy 1.5.30` passed **4/4** (`st_1547f99a`, strict reverse order `["selftest-b", "selftest-a"]`). However, `hc 0.1.23 × agy 1.5.30` reproducibly answered S3 in arrival order `["selftest-a", "selftest-b"]` on both `st_1547f99a` and `st_d1a08638` (with S1, S2, S4 passing and zero cross-wire in S3), causing post-MF-22's strict reverse-order check to report `FAIL (reply_order_not_reversed)`. Follow-up needed if S3 on `hc × agy` should queue/delay A or wait for both prompts before `agy` begins answering on `hc`.
3. **`dsh 0.2.2-rc.5` zero-credential live probe (post-MF-01/MF-17/MF-21)**: Cleanly exempted from `--allow-existing-auth` (uses `isolation: "temporary_home"`, never reads `~/.dsh/.credentials.yaml`), passed real ACP `initialize` + `session/new` + ordinary `patmat-rs mcp` mount + host binding + post-exit exclusion + `pane_input_writes == 0` on both `herdr` and `hc`, and honestly exited `13` (`unverified / authentication_unavailable`). Persisted report: `~/.local/state/patmat/selftest/st_3bf57127bb6f79d088c12ec916a90420/report.json` (`0600`).

---

## 3. 4 Desktops × 2 Hosts Verification Matrix (8 Combinations)

> **Evidence Boundary**: `ISOLATED MCP PASS` proves the compiled `patmat-rs mcp --manage --client <id>` binary, isolated Rust daemon, full `evaluate_origin_with_invariants` + `<Product>DesktopProfile::evaluate_origin` pipeline, P0-A/B/C checks, and temp-HOME config helpers on `d4bbfc1`. It is **NOT** `REAL DESKTOP PASS`. All 8 live GUI/Touch ID combinations remain **`UNVERIFIED — awaiting human Touch ID & GUI run`**.

| # | Desktop Client & Observed App Bundle | Host | Code & Offline Unit | Isolated Daemon + MCP (`d4bbfc1`) | Native App Signature (Read-Only User Session) | Real Launcher Provenance | Real Desktop Roundtrip & Re-query | Real Disable / Revoke / Reconnect | Ticket Status |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `antigravity-desktop`<br>`/Applications/Antigravity.app` `2.40.0` (`com.google.antigravity`, Team `EQHXZ8M8AV`) | `herdr 0.9.5` | **PASS** (`3/3`) | **ISOLATED MCP PASS** (`desktop_antigravity` `4/4`) | **PASS** (`codesign --verify --deep --strict` OK; single-hop `language_server` observed in read-only `ps`) | `UNVERIFIED — awaiting human Touch ID & GUI run` (`safe_to_suggest_shared_write=false`) | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` | **PENDING HUMAN** |
| 2 | `antigravity-desktop` (`2.40.0`) | `hc 0.1.23` / `Herdr.app` | **PASS** (`3/3`) | **ISOLATED MCP PASS** (`desktop_antigravity` `4/4`) | **PASS** | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` | **PENDING HUMAN** |
| 3 | `codex-desktop` (**Codex view ONLY**)<br>`/Applications/ChatGPT.app` `26.1209.41427` (`com.openai.codex`, Team `2DC432GLL2`) | `herdr 0.9.5` | **PASS** (`5/5`) | **ISOLATED MCP PASS** (`desktop_codex` `5/5`, incl. concurrent A/B reverse-order) | **PASS** (main app + `Codex (Aperitif).app`); **FAIL** (fail-closed) on unsigned `codex-cli/bin/codex` | **BLOCKED / UNVERIFIED** (`#17` §2.3: live `ChatGPT.app` currently spawns MCP via `Codex (Aperitif) -> CodexCLI.app/Contents/MacOS/codex`, rejected by P0-B `FORBIDDEN_ORIGIN_BASENAMES`; requires human check & policy decision) | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` | **PENDING HUMAN** |
| 4 | `codex-desktop` (`26.1209.41427`, Codex view ONLY) | `hc 0.1.23` / `Herdr.app` | **PASS** (`5/5`) | **ISOLATED MCP PASS** (`desktop_codex` `5/5`) | **PASS** (main + Aperitif); **FAIL** (fail-closed) unsigned bundled `codex` | **BLOCKED / UNVERIFIED** (same `#17` §2.3 finding) | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` | **PENDING HUMAN** |
| 5 | `deepseek-desktop` (independent of `dsh` CLI)<br>`/Applications/DeepSeek Harness.app` `0.3.0-rc.1` (`com.deepseek.dsh`, Team `NAN929V4UM`) | `herdr 0.9.5` | **PASS** (`3/3`) | **ISOLATED MCP PASS** (`desktop_deepseek` `4/4`, Settings UI registration, zero `cordis.patch.yml` writes) | **PASS** (`codesign --verify --strict` OK; unsigned bundled `node`/`dsh` & `link-entry` rejected) | `UNVERIFIED — awaiting human Touch ID & GUI run` (verify direct `dsh-desktop-host` vs `DeepSeek Harness Helper`) | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` | **PENDING HUMAN** |
| 6 | `deepseek-desktop` (`0.3.0-rc.1`) | `hc 0.1.23` / `Herdr.app` | **PASS** (`3/3`) | **ISOLATED MCP PASS** (`desktop_deepseek` `4/4`) | **PASS** | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` | **PENDING HUMAN** |
| 7 | `claude-desktop` (independent of Claude Code)<br>`/Applications/Claude.app` `18.19841.1` (`com.anthropic.claudefordesktop`, Team `Q6L2SF6YDW`) | `herdr 0.9.5` | **PASS** (`5/5`) | **ISOLATED MCP PASS** (`desktop_claude` `5/5`, incl. concurrent Claude Code separation & disconnect recovery) | **PASS** (`codesign --verify --deep --strict` OK; `claude` CLI & `Claude Code URL Handler.app` rejected) | `UNVERIFIED — awaiting human Touch ID & GUI run` (verify direct `Contents/MacOS/Claude` launch chain) | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` | **PENDING HUMAN** |
| 8 | `claude-desktop` (`18.19841.1`) | `hc 0.1.23` / `Herdr.app` | **PASS** (`5/5`) | **ISOLATED MCP PASS** (`desktop_claude` `5/5`) | **PASS** | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` | **PENDING HUMAN** |

---

## 4. Doctor, Failure-Recovery & Cleanup Summary (`d4bbfc1`)

### 4.1 Live `doctor --json --no-start` Evidence on `d4bbfc1`

Executed directly with `./scripts/patmat doctor --json --no-start` (zero service starts, zero paid calls, zero dotfile writes):

| Layer | Plain Terminal (Daemon Stopped) | Inside `herdr` (`HERDR_ENV=1 HERDR_PANE_ID=w1:p1`, Daemon Running) |
|---|---|---|
| `install` | `patmat_binary`, `path`, `jq`, `herdr_sidebar`, skills/pointers/MCP PASS; `herdr_integrations` = `unknown` (`would_start_service`); `cards_mod` = `fail` (`cards_mod_outdated` — pre-existing user install on `main`, untouched per safety rules; exits `1` honestly) | Same |
| `version` | `patmat=0.1.0` (`verified`), `herdr 0.9.5` (`unverified`), `hc 0.1.23` (`unverified`), `claude 2.1.346` (`unverified`), `codex-cli 0.177.3` (`unverified`), `grok 1.0.112` (`unverified`), `agy 1.5.30` (`unverified`), `dsh 0.2.2-rc.5` (`unsupported` — pane input permanently forbidden, ACP selftest available, ordinary spawn disabled) | Same + `daemon=0.1.0` (`verified`) |
| `daemon` | `warn` / `daemon_stopped` (`wakes_service=false`, socket not created) | `pass` (`id=d_339934563c72b1571916569d82ac55e8`, `proto=1`, `schema=1`) + `delivery_state` = `warn` / `delivery_unknown` (surfaced live `herdr/codex` stalled deliveries with inspect guidance) |
| `host` | `herdr` & `hc` = `unknown` (`would_start_service`, `wakes_service=false`) | Same (`would_start_service`, `wakes_service=false`) |
| `identity` | `not_applicable` | `unknown` (`target="w1:p1"`, `reason="would_start_service"`, `wakes_service=false`) |
| `login` | All 5 CLIs (`claude`, `codex`, `grok`, `agy`, `dsh`) = `unknown` (`no_reliable_local_signal`, `wakes_service=false`, 0 paid calls) | Same |
| `management` | `unknown` (`daemon_stopped`) | `not_applicable` (`no paired desktop management clients registered`) |

### 4.2 Zero-Dotfile-Mutation & Cleanup Proof (Pre-Run vs Post-Run)

| Resource / Dotfile | Pre-Run Observation | Post-Run Observation | Verdict |
|---|---|---|---|
| `~/.codex/config.toml` | `6285b33ff296b3e090bd918f98abd9ebd5369b291b8bb525b12879c5da52c65a` | `6285b33ff296b3e090bd918f98abd9ebd5369b291b8bb525b12879c5da52c65a` | **IDENTICAL** |
| `~/.gemini/config/mcp_config.json` | `614f30590ce9fcad639eb173cc7dedefa55ffe556a714d85a7124a7fe16e6cca` | `614f30590ce9fcad639eb173cc7dedefa55ffe556a714d85a7124a7fe16e6cca` | **IDENTICAL** |
| `~/.gemini/antigravity-cli/settings.json` | `87c9c3ade2f1354b4c079e0375a2e88758afaa369d0413f611a4b889c7908dec` | `87c9c3ade2f1354b4c079e0375a2e88758afaa369d0413f611a4b889c7908dec` | **IDENTICAL** |
| `~/.grok/config.toml` | `4aa15a410a922db8ca994401e66c8be43b39aa11348cd6535e3aa56da10bf875` | `4aa15a410a922db8ca994401e66c8be43b39aa11348cd6535e3aa56da10bf875` | **IDENTICAL** |
| `~/.grok/trusted_folders.toml` | `bcadc66e5844492ec370dbc6d3330a1b443ce5fdfb634ae8d9045094d4bad6ff` | `bcadc66e5844492ec370dbc6d3330a1b443ce5fdfb634ae8d9045094d4bad6ff` | **IDENTICAL** |
| `~/.dsh/.credentials.yaml` | `7f3ce8837fe6a2053f15b64c33ac1de5ec82a59467e434b3e1b4208a3ba637f7` | `7f3ce8837fe6a2053f15b64c33ac1de5ec82a59467e434b3e1b4208a3ba637f7` | **IDENTICAL** |
| `~/Library/Application Support/Claude/claude_desktop_config.json` | `a17877b12cd8dc2070a78a7e8e7234f028237c516f5423de7bf78bd337af94c2` | `a17877b12cd8dc2070a78a7e8e7234f028237c516f5423de7bf78bd337af94c2` | **IDENTICAL** |
| `~/.local/bin/patmat` | `/Users/nineofour/pat-mat/scripts/patmat` | `/Users/nineofour/pat-mat/scripts/patmat` | **IDENTICAL** |
| `herdr session list --json` | Only `default` (`running: true`) | Only `default` (`running: true`) | **CLEAN** |
| `hc server status --json` | PID `23039` (`id=7fc56237…`, `live: 0`) | PID `23039` (`id=7fc56237…`, `live: 0`, untouched) | **CLEAN** |
| `pgrep -fl patmat-rs` & `dsh --profile` | Clean | `0` stray `patmat-rs`, `0` stray `dsh --profile` | **CLEAN** |
| `/private/tmp/{patmat-selftest,pmst,pmdsh}-*` | Clean | `0` leftover temp directories | **CLEAN** |

---

## 5. Human Acceptance Checklist (Remaining User-Only Items to Close Phase 1)

Complete these steps on the final merged Phase 1 candidate revision (after `fix-last-2` + `ticket-20` land on `phase1-integration`):

### Step 1 · Install Candidate & Verify Clean `doctor`
- [ ] Review diff and run `./scripts/patmat install` (updates `~/.config/herdr-app/mods/patmat` & release binary), then run `patmat doctor --json --no-start` and `patmat doctor` (inside `herdr` and `Herdr.app`) to confirm zero `fail` items.

### Step 2 · Remaining Live CLI × Host Verifications (User Credentials & Herdr.app GUI)
- [ ] **Open `Herdr.app` GUI** (`herdr-app status` returns live window) so `hc` runs verify both `herdr-core` and GUI sidebar/cards integration.
- [ ] **`agy × hc` S3 reverse-order follow-up**: Re-run `./scripts/patmat selftest --host hc --client agy --yes --allow-existing-auth --timeout 180 --json` (and decide whether S3 prompt pacing on `hc` needs adjustment if `agy` continues answering `["selftest-a", "selftest-b"]`).
- [ ] **`claude` CLI × `{herdr, hc}`**: After restoring Claude billing or supplying `ANTHROPIC_API_KEY`, run:
  `./scripts/patmat selftest --host all --client claude --workspace-root "$(pwd)/target" --yes --allow-existing-auth --timeout 180 --json`
- [ ] **`grok` CLI × `{herdr, hc}`**: After replenishing/upgrading Grok quota, run:
  `./scripts/patmat selftest --host all --client grok --workspace-root "$(pwd)/target" --yes --allow-existing-auth --timeout 180 --json`
  (Verify Event 2 independent re-query and check Grok TUI 3-line collapse handling.)
- [ ] **`dsh` CLI × `{herdr, hc}`**: With an authorized `DEEPSEEK_API_KEY`, run:
  `DEEPSEEK_API_KEY="<key>" ./scripts/patmat selftest --host all --client dsh --yes --timeout 180 --json`
  (Only promote `spawn dsh` in a follow-up after both hosts pass bidirectional Q&A with `pane_input_writes == 0`.)
- [ ] **Optional `codex` & `agy` × `Herdr.app` GUI**: Re-run `codex` and `agy` on `--host hc` with `Herdr.app` open to upgrade `Herdr.app GUI` from `UNVERIFIED` to `PASS`.

### Step 3 · 4 Desktop Management Clients (Touch ID + Real GUI)
Follow each client's dedicated runbook (`docs/desktop/{antigravity,codex,deepseek,claude}.md`):
- [ ] **Antigravity Desktop (`#16`)**: `patmat manage pair antigravity-desktop --app "/Applications/Antigravity.app"` (Touch ID) -> register `patmat-manage` (backup `~/.gemini/config/mcp_config.json`, preserve symlink) -> verify real `language_server` chain AND confirm `agy` CLI gets `[]`/`auth_denied` -> live roundtrip + independent `get_result` on both `herdr` and `hc` -> disconnect/late-reply/reconnect -> disable & `patmat manage revoke antigravity-desktop`.
- [ ] **Codex Desktop (`#17`, Codex view ONLY)**: `patmat manage pair codex-desktop --app "/Applications/ChatGPT.app"` (Touch ID) -> inspect real MCP launch chain (`#17` §2.3 `CodexCLI.app` provenance finding — adjudicate before relaxing P0-B!) -> verify concurrent conversations A/B reverse-order with zero cross-wire on both `herdr` and `hc` -> disconnect/reconnect -> disable & revoke.
- [ ] **DeepSeek Harness Desktop (`#18`)**: `patmat manage pair deepseek-desktop --app "/Applications/DeepSeek Harness.app"` (Touch ID) -> register `patmat-manage` via Desktop Settings UI (`dsh-mcp-manager`, zero manual edits to `cordis.patch.yml`) -> inspect real parent PID chain -> live roundtrip + `get_result` against real non-`dsh` targets on both `herdr` and `hc` -> disconnect/reconnect -> disable & revoke.
- [ ] **Claude Desktop (`#19`)**: `patmat manage pair claude-desktop --app "/Applications/Claude.app"` (Touch ID) -> register `patmat-manage` in `~/Library/Application Support/Claude/claude_desktop_config.json` (confirm `~/.claude.json` untouched) -> verify real `Contents/MacOS/Claude` launch chain -> live roundtrip + `get_result` on `herdr` and `hc` while Claude Code runs concurrently (confirm sender separation) -> disconnect/late-reply/reconnect -> disable & revoke.

### Step 4 · Record Final Evidence & Close Phase 1
- [ ] Fill the per-client live evidence tables (`build_revision`, client/host/daemon versions, unique marker, `ask_id`, target instance, first-reply location, independent re-query location, redacted digest, duration, cleanup) and update verdict from `PENDING HUMAN ACCEPTANCE` to `ACCEPTED` only when all 18 required `client × host` cells pass.
