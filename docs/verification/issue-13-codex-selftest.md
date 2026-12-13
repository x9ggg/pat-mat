# Issue #13 · Codex CLI (`codex 0.177.3`) Real Selftest Verification Report

> **Scope**: Implement `patmat selftest` (rulings Q20, Q25, Q27; rulings `#82`, `#147`, `#184`, `#205`, `#221`) and execute real Codex CLI (`codex-cli 0.177.3`) bidirectional, concurrent, and waiter-cancellation/reconnect verification on both `herdr 0.9.5` and `hc 0.1.23` (`herdr-core` backend), plus live `Herdr.app 0.1.21` GUI surface verification using isolated spaces/sessions and zero user-dotfile mutations.
> **Latest Live CLI Revision**: `phase1-integration@4395b4b7ff500b088b6d81e99ebe196c76e1690e` (`patmat 0.1.0`, `build_revision="4395b4b"`, release binary SHA-256 `f3c6c531cea688ee855fc476b898abab806e24346ba30923e8e4c49fa81596c4`, resident daemon `d_e2adecf3299b74207a442d658c933e02`, PID `75361`, `test_mode=false`)
> **Latest Live `Herdr.app` GUI Revision**: `phase1-integration@a6cce2f9fa52b82a70d3ca0c1bddb0bcd7606f0a` (`Herdr.app 0.1.21`, `hc 0.1.23`, candidate binary SHA-256 `df8947b019f77b4b246f35a22845288e1c7bb3b7a6d8dc1bfb4c5b2d334facd3`)
> **Date**: 2026-12-13 (final Phase B v3 live CLI run & live `Herdr.app` GUI verification)
> **Secrets / raw screens**: Redacted; only structured Q27 metadata, markers, ask IDs, locations, SQLite timestamps, durations, SHA-256 digests, and cleanup counts are recorded.

---

## 1. Executive Summary

| Host / Surface | Client | Candidate Revision | Overall Status | Scenarios Passed | Total Duration | Cleanup |
| --- | --- | --- | --- | --- | --- | --- |
| `herdr 0.9.5` (isolated headless session) | `codex-cli 0.177.3` | `4395b4b` | **PASS** (exit `0`) | **4 / 4** (strict S1–S4, zero fallback) | `115,091 ms` | `created=4, removed=4, retained=0, errors=0` |
| `hc 0.1.23` (isolated `herdr-core` backend) | `codex-cli 0.177.3` | `4395b4b` | **PASS** (exit `0`) | **4 / 4** (strict S1–S4, zero fallback) | `121,710 ms` | `created=4, removed=4, retained=0, errors=0` |
| Combined live selftest (`--host all --client codex`) | `codex-cli 0.177.3` | `4395b4b` | **PASS** (exit `0`) | **8 / 8** | `236,830 ms` | `created=8, removed=8, retained=0, errors=0` |
| **`Herdr.app 0.1.21` Live GUI** (isolated unfocused space `pm-gui-verify`) | `codex-cli 0.177.3` | `a6cce2f` | **PASS** | **8 / 8 GUI checks** (`who`/sidebar/overlay parity, Chinese cards, `--doing ""`, live `ask`/`reply`/`result`, `spawn`/`dismiss`, `pane.focus`/`terminal.peek`, `dsh` exclusion, `/exit` shell exclusion) | Live GUI session | Reverse-order teardown clean; `mods/patmat` restored (exact SHA-256) |

> [!NOTE]
> **Historical progression**: The initial `#13` ticket pass (`st_6b55a65f09931f6192ae4e03a352f4d9` on `db2050d` + `ticket-13`, `8/8` in `158,014 ms`), post-review refresh (`st_ca2cdf1f154061cc20b1aae54ea125be` on `d4bbfc1`, `8/8`), and Phase B v2 run (`st_84bd5a89b11939d71f9442cedb520873` on `cfff25c`, `8/8`, which proved the wrap-resilient S3-A receipt fix) are superseded by the final hardened Phase B v3 run (`st_9b7644444930bd3f1fc12f2123e6a2b7` on `4395b4b`) recorded below, which additionally enforces strict 2-stage HOLD/RELEASE in S3 and strict 2-stage waiter cancellation (`0 -> 1 -> 0`) with zero fallback in S4.

---

## 2. Latest Live Execution Command & Isolation Guardrails (`4395b4b`)

- **Command**:
  ```bash
  ./scripts/patmat selftest --host all --client codex --yes --allow-existing-auth --timeout 180 --json
  ```
- **Run ID**: `st_9b7644444930bd3f1fc12f2123e6a2b7`
- **Persisted redacted report**: `~/.local/state/patmat/selftest/st_9b7644444930bd3f1fc12f2123e6a2b7/report.json` (mode `0600`)
- **Authorization & Auth-Reuse Gate (Rulings `#100` & `#147`)**: Upfront cost notice printed; paid calls explicitly confirmed via `--yes`, and existing `$HOME` auth reuse explicitly confirmed via separate `--allow-existing-auth` flag (non-TTY runs without both flags fail closed with exit `2`).
- **Isolation (`isolated_workdir_with_existing_auth`, `transport=patmat_mcp`, `mcp_status=isolated_mcp_configured`, `workspace_strategy=system_temp`)**:
  - Each combination created an exclusive `0700` temp workspace with its own `work/`, restricted `bin/patmat` wrapper pointing directly to the candidate release `patmat-rs`, and `resources.json` manifest.
  - Each Codex process ran with `--no-daemon -s read-only -a never -C <work_dir> -c check_for_update_on_startup=false -c model_reasoning_effort="low"`, in-memory `-c mcp_servers.patmat.command="<workspace>/bin/patmat"`, and explicit per-tool MCP approval overrides (`mcp_servers.patmat.tools.{who,card,ask,reply,tell,get_result,doctor}.approval_mode="approve"`).
  - Existing user Codex login was reused read-only; `~/.codex/config.toml` (SHA-256 `6285b33ff296b3e090bd918f98abd9ebd5369b291b8bb525b12879c5da52c65a`) and `~/.local/bin/patmat` were **NEVER modified**.
  - User's live `herdr` `default` session and default `herdr-core` (PID `23039`) were **NEVER touched**.

---

## 3. Latest Live Scenario Evidence (`st_9b7644444930bd3f1fc12f2123e6a2b7`, `4395b4b`)

### 3.1 `herdr 0.9.5` × `codex-cli 0.177.3` — **PASS (4 / 4)**

- **Isolated session**: `herdr/patmat-selftest-9b764444` (3 fresh Codex panes warmed up until all 3 reported host-verified `herdr:codex` `agent_session.value` UUIDs per Ruling `#82`).
- **Nonce**: `107ac57c35db02b8` · **Duration**: `115,091 ms` · **Cleanup**: `created=4, removed=4, retained=0, errors=0`
- **`herdr 0.9.5` `agent_prompt_stalled` -> `delivery_unknown` & Wrap-Resilient Receipt**: `herdr 0.9.5` (`codex.toml 2026.10.11.1`) does not observe a `working` transition within 5s for `codex-cli 0.177.3`, returning `agent_prompt_stalled` even though Codex receives and executes every prompt. Per Q17 and Ruling `#82`, `patmat` truthfully records `delivery_state: "unknown"` (exit `7`, zero automatic resends), returns the durable `request_id`, uses the wrap-resilient S3-A receipt matcher (`32c5fb8` / `b9d320c`) so wrapped TUI lines never lose the `[pat&mat ask ...]` receipt, and verifies both visible Event-1 reply delivery and independent Event-2 `get_result` re-query.

| Scenario | Status | Ask ID(s) | Target | Delivery State (SQLite) | First Reply / Re-query Locations | Reply SHA-256 | Duration |
| --- | --- | --- | --- | --- | --- | --- | ---: |
| S1 `round_trip_initiate` | **PASS** | `selftest-a-214d15f700c0fb58ac6fbd72e0a39c32` | `selftest-r@w1:p3` | `unknown` (`agent_prompt_stalled`), `created=1797181163180`, `saved=1797181169675` | `herdr/patmat-selftest-9b764444/w1:p1` (Event 1 + client Event 2) | `9c9c0b442f5cf264f78f01558ccc0fa5af3d9d3ed4b294f58dec268e13a87061` | `26,028 ms` |
| S2 `round_trip_receive` | **PASS** | `selftest-r-9d3b119242b795a0342bf1f3b249eb2c` | `selftest-a@w1:p1` | `unknown` (`agent_prompt_stalled`), `created=1797181192058`, `saved=1797181197512` | `herdr/patmat-selftest-9b764444/w1:p3` (Event 1 + client Event 2) | `edec8683535a14c31fae891bf0cb5571ce67772b618b163e8302fc209bfc8a15` | `29,343 ms` |
| S3 `concurrent_reverse_order` | **PASS** | A: `selftest-a-162da35690ca135f0fd7c17ee2da8d28`<br>B: `selftest-b-4be35f0627934b594ccbd2a9aa4d29bd` | `selftest-r@w1:p3` | Both `unknown`; strict 2-stage HOLD/RELEASE reverse order `["selftest-b","selftest-a"]` | A: `…/w1:p1`, B: `…/w1:p2` + daemon IPC cross-check (zero cross-wire) | A: `7b772935fa0f46b394d9fba7ef2690e8347390b9d19cb8e3cb0b3f54b676f357`<br>B: `1d074df8bd54ddcd0bd8649b29313dc2294c0309eecd6427f0e1a303b9820f9b` | `20,624 ms` |
| S4 `stop_waiter_reconnect` | **PASS** | `selftest-a-7bd30917425e693eb83fe5acb156f60a` | `selftest-r@w1:p3` | `unknown` (`agent_prompt_stalled`), `created=1797181231294`, `saved=1797181241284` | `herdr/patmat-selftest-9b764444/w1:p1` + daemon IPC cross-check | `9e433140300c18dde926145fcf1b8c7818c2ecfbf13c1299f07ed9c37f8f9766` | `11,205 ms` |

### 3.2 `hc 0.1.23` (`herdr-core` backend) × `codex-cli 0.177.3` — **PASS (4 / 4)**

- **Isolated core**: `HC_SESSION=patmat-selftest-9b764444` (isolated XDG dir, `notes = false`, `draft_wait = 0`; clean OSC 7501 `idle -> working -> done` transitions and `delivery_state: "delivered"` on all 4 scenarios).
- **Nonce**: `5244db8eb5e1eafe` · **Duration**: `121,710 ms` · **Cleanup**: `created=4, removed=4, retained=0, errors=0`

| Scenario | Status | Ask ID(s) | Target | Delivery State (SQLite) | First Reply / Re-query Locations | Reply SHA-256 | Duration |
| --- | --- | --- | --- | --- | --- | --- | ---: |
| S1 `round_trip_initiate` | **PASS** | `selftest-a-ba9b64d90d9b05d2a093cdf3e3c44b13` | `selftest-r@t3` | `delivered`, `created=1797181275106`, `saved=1797181282449`, `notif=delivered` | `hc/patmat-selftest-9b764444/t1` (Event 1 + client Event 2) | `288a574fac679dd271b92c87b91907c3100c4abcbc4f366ea374fb0fd0c99cbe` | `50,215 ms` |
| S2 `round_trip_receive` | **PASS** | `selftest-r-572b5403c7dd1d4ce0b3316f7a739b45` | `selftest-a@t1` | `delivered`, `created=1797181310603`, `saved=1797181314767`, `notif=delivered` | `hc/patmat-selftest-9b764444/t3` (Event 1 + client Event 2) | `e9be8e319655fb537251aff3c5c590ab4e6e8ff9709e421845b329aee4efb75a` | `29,333 ms` |
| S3 `concurrent_reverse_order` | **PASS** | A: `selftest-a-8e2f90fd475004d5eb70e9e46d392beb`<br>B: `selftest-b-0730b4fbeeae71c5a71ca8aa27d2bf62` | `selftest-r@t3` | Both `delivered` + `notif=delivered`; strict 2-stage HOLD/RELEASE reverse order `["selftest-b","selftest-a"]` | A: `…/t1`, B: `…/t2` + daemon IPC cross-check (zero cross-wire) | A: `2bbe308e445191774ee493609f9033751382ed4fcfcbf6f419e3451bdf26285f`<br>B: `d80f15448cc13d6c1a771be9e800f09b1a026b90b826bd534256706a83a96124` | `25,334 ms` |
| S4 `stop_waiter_reconnect` | **PASS** | `selftest-a-e1b43770142ff07c2214687ea6610865` | `selftest-r@t3` | `delivered`, `created=1797181356569`, `saved=1797181363515`, `notif=delivered` | `hc/patmat-selftest-9b764444/t1` + daemon IPC cross-check | `c2eae19f8e230caed113f1272bec5a2ace39da1d9176516b67372d9335efb1c8` | `9,990 ms` |

### 3.3 Strict 2-Stage S3 Reverse-Order & S4 Waiter-Cancellation Proof (Read-Only SQLite + `s4_evidence`)

- **S3 strict HOLD/RELEASE reverse-order timestamps**:
  - `codex × herdr`: `A.created_at (1797181210616) < B.created_at (1797181216146, +5,530 ms) < B.reply.saved_at (1797181221432, +5,286 ms) < A.reply.saved_at (1797181230538, +9,106 ms)` — **STRICTLY SATISFIED**, zero cross-wire (`w1:p1` vs `w1:p2`).
  - `codex × hc`: `A.created_at (1797181333607) < B.created_at (1797181333966, +359 ms) < B.reply.saved_at (1797181340588, +6,622 ms) < A.reply.saved_at (1797181345900, +5,312 ms)` — **STRICTLY SATISFIED**, zero cross-wire (`t1` vs `t2`).
- **S4 strict 2-stage HOLD -> Arm (`0 -> 1`) -> Cancel (`1 -> 0`) -> RELEASE (`s4_evidence`, zero fallback)**:

| Field | `codex × herdr` (`selftest-a-7bd30917…`) | `codex × hc` (`selftest-a-e1b43770…`) |
| --- | --- | --- |
| `hold_receipt_observed` / `hold_pending_verified` | `true` / `true` | `true` / `true` |
| `waiter_observation_mode` | `selftest_unknown_wait` (`ObservePendingWait`, since `herdr` reported `delivery_state=unknown`) | `ordinary_get_result` (`delivery_state=delivered`) |
| `ask_waiter_count` (`before -> armed -> after_cancel`) | `0 -> 1 -> 0` | `0 -> 1 -> 0` |
| `global_waiters` (`before -> armed -> after_cancel`) | `0 -> 1 -> 0` | `0 -> 1 -> 0` |
| `waiter_armed_at_ms` / `cancel_requested_at_ms` | `1797181236766` / `1797181236766` | `1797181356962` / `1797181356962` |
| `waiter_cancelled_at_ms` | `1797181236844` (`+78 ms`) | `1797181356984` (`+22 ms`) |
| `release_sent_at_ms` | `1797181236879` (`+35 ms` after cancel) | `1797181357007` (`+23 ms` after cancel) |
| `reply_saved_at_ms` | `1797181241284` (`+4,405 ms` after release) | `1797181363515` (`+6,508 ms` after release) |
| Strict ordering (`cancelled < release < saved`) | **`1797181236844 < 1797181236879 < 1797181241284` (PASS)** | **`1797181356984 < 1797181357007 < 1797181363515` (PASS)** |
| `client_cancelled` / `daemon_released` / `pending_after_cancel` / `release_submitted` | `true` / `true` / `true` / `true` | `true` / `true` / `true` / `true` |
| `reconnect_sha256_match` / `cross_check_sha256_match` | `true` / `true` | `true` / `true` |
| `daemon_id_before == daemon_id_after` | `d_e2adecf3299b74207a442d658c933e02` (match) | `d_e2adecf3299b74207a442d658c933e02` (match) |

---

## 4. Live `Herdr.app 0.1.21` GUI Verification (`a6cce2f`)

Executed against the running `Herdr.app 0.1.21` GUI (PID `82087`) and default `herdr-core` (`hc 0.1.23`, PID `23039`, `core.id = 7fc56237800ad9be2241337f9e185e84`) in an isolated unfocused space `pm-gui-verify` (`sp63d67b94fd5083675b2a918143d7336d`) using per-invocation `-c mcp_servers.patmat.*` overrides (zero edits to `~/.codex/config.toml` or `~/.local/bin/patmat`):

| GUI Check | Result | Concrete Observed Evidence |
| --- | --- | --- |
| **Mod hot-swap & `herdr-app check`** | **PASS** | Backed up `~/.config/herdr-app/mods/patmat/{main.js,mod.json}`, hot-swapped candidate `main.js` (SHA-256 `903b4801...`) with zero `Herdr.app` restart; `herdr-app check` passed, `patmat doctor --no-start --json` flipped `install/cards_mod` to `pass`, `herdr-app do mod.open --name patmat` rendered floating `pat&mat` overlay with `"errors": []`. |
| **GUI / core / `patmat who` parity** | **PASS** | Live `codex 0.177.3` terminals `t1z` (`gui-alpha`) and `t20` (`gui-beta`) appeared identically in `herdr-app ls`, `hc ls --all --json`, `patmat who --json` (`listed: true`, `agent: "codex"`), native `Agents` sidebar (`Agents 2 / Idle 2`), and `pat&mat` floating overlay. |
| **Chinese cards & `--doing ""` clear** | **PASS** | Posted `中文测试` / `gui-alpha` / `GUI验收` / `核对浮窗` (`t1z`) and `测试乙` / `gui-beta` / `并发核对` / `等待问答` (`t20`); `patmat card --doing ""` removed `patmat.doing`/`doing_at` from `hc get`, `patmat who`, and live `herdr-app shot` frame while keeping name/role intact. |
| **Live `ask` -> `reply` -> `result` + GUI status dots** | **PASS** | `gui-alpha@t1z` (`i_0f93435b5f07a9b46756a2d44a7253c7`) asked `gui-beta@t20` (`i_203530cbb3902663ce6374869060057d`): `ask_id=gui-alpha-00d5c3532458abfef9385675dbb63c65`, `op_f6c88f86ac967d3ac507710cbc4cab28`. `t20` transitioned `idle -> working`, called MCP `reply` (`GUI-REPLY-TOK-2240`, ~8.6s), delivered reply into `t1z`, `result --wait 90 --json` returned `answer="answered"`, `notification="delivered"`, and screenshots confirmed native sidebar (`Idle -> Working -> Done`) + overlay dot transitions (grey -> amber -> blue). |
| **Parent-child `spawn` & `dismiss`** | **PASS** | `patmat spawn codex --name "子代理" --full-name "gui-child" --role "父子层级验证"` from `t1z` created pane-less child `t21` (`parent: "t1z"`, nested in both `pat&mat` overlay and native sidebar); `patmat dismiss gui-child` closed `t21` cleanly and removed it from all views. |
| **`pane.focus` & `terminal.peek`** | **PASS** | `herdr-app do pane.focus` switched between `t20` and `t1z`; `herdr-app do terminal.peek --terminal t21` opened the peek sheet (`overlays: ["patmat", "layout"]`, `gui-child idle from t1z`) and `overlay.close` dismissed only the peek sheet. |
| **Plain-shell exit exclusion & stale ask rejection** | **PASS** | After `/exit` on `t20` (`foreground: "zsh"`, sticky `reported: true` + stale `patmat.*` labels), candidate `mods/patmat/main.js` (`isShell(p)` guard ahead of `reported`), `patmat who`, and native sidebar all excluded `t20`; `patmat ask gui-beta` rejected with `target_not_found` (exit `5`). |
| **Reverse-order teardown & restore** | **PASS** | Closed overlay, tabs, space, and owned terminals (`hc ls --all --json` -> `terminals: []`, `herdr-app ls` -> `spaces: []`); restored `~/.config/herdr-app/mods/patmat/{main.js,mod.json}` to exact original SHA-256 (`f9e51223...` / `9230c13c...`); `Herdr.app` PID `82087` and default `herdr-core` PID `23039` untouched. |

---

## 5. Real Interoperability Bugs Found & Fixed During Phase 1

1. **`hc 0.1.23` isolated-core socket routing (`crates/patmat-host/src/hc.rs`)**: `HcAdapter` sets both `HC_TERMINAL_SOCKET` and `HC_SOCKET` to `session.endpoint` whenever an explicit core socket is present.
2. **`herdr 0.9.5` + `codex 0.177.3` `herdr:codex` `agent_session` caller resolution & incarnation hardening (Ruling `#82` & `MF-05`)**: Strict production `herdr:codex` schema validation, `v1:<terminal_id>:<session_uuid>` incarnations, read-only discovery before verified `agent_session`, and serialized per-session reconciliation (`MF-10`).
3. **Full-screen TUI status-bar anchoring & wrap-resilient S3-A receipt (`32c5fb8` / `b9d320c`)**: `screen_delta` avoids false anchoring on Codex's static bottom footer, and S3-A receipt verification tolerates narrow terminal line wrapping on `herdr 0.9.5`.
4. **Strict 2-stage S3 HOLD/RELEASE & S4 waiter cancellation (`6fe7a71`, `6237435` / `4395b4b`)**: Eliminated timing races in S3 and S4 so both `herdr` (`ObservePendingWait` under `delivery_unknown`) and `hc` (`ordinary_get_result`) prove `ask_waiter_count 0 -> 1 -> 0` and `waiter_cancelled_at < release_sent_at < reply_saved_at` with zero fallback.

---

## 6. Post-Run Cleanup & Dotfile Immutability Proof (`4395b4b`)

Verified after `st_9b7644444930bd3f1fc12f2123e6a2b7`:
- `~/.codex/config.toml` SHA-256: `6285b33ff296b3e090bd918f98abd9ebd5369b291b8bb525b12879c5da52c65a` (identical before & after; all 13/13 monitored dotfiles identical).
- `herdr session list --json`: ONLY pre-existing `default` session (`running: true`); zero `patmat-selftest-*` sessions remain.
- `hc server status --json`: default `herdr-core` PID `23039` untouched (`live: 0`, `finished: 0`); zero isolated cores lingering.
- Resident daemon `d_e2adecf3299b74207a442d658c933e02` (`4395b4b`, PID `75361`): `active_waiters=0`, zero stray `selftest` processes, `0` new `/private/tmp/pm*` directories left behind.
