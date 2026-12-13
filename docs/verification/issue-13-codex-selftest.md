# Issue #13 · Codex CLI (`codex 0.177.3`) Real Selftest Verification Report

> **Scope**: Implement `patmat selftest` (rulings Q20, Q25, Q27; ruling #82) and execute real Codex CLI (`codex-cli 0.177.3`) bidirectional, concurrent, and reconnect verification on both `herdr 0.9.5` and `hc 0.1.23` (`herdr-core` backend) using isolated sessions and zero user-dotfile mutations.
> **Date**: 2026-12-13 (local time ~15:17–15:20)
> **Build revision**: `db2050d` + `ticket-13` changes (`patmat 0.1.0`, daemon `d_949f7b191cda68902c0be4f13f78800d`)
> **Secrets / raw screens**: Redacted; only structured Q27 metadata, markers, ask IDs, locations, durations, SHA-256 digests, and cleanup counts are recorded.

---

## 1. Executive Summary

| Host | Host Surface | Client | Overall Status | Scenarios Passed | Total Duration | Cleanup |
| --- | --- | --- | --- | --- | --- | --- |
| `herdr` | `herdr 0.9.5` (isolated headless session `patmat-selftest-6b55a65f`) | `codex-cli 0.177.3` | **PASS** | **4 / 4** | `83,449 ms` | `created=4, removed=4, retained=0, errors=0` |
| `hc` | `hc 0.1.23` (isolated `herdr-core` backend; **Herdr.app GUI not running — GUI surface UNVERIFIED**) | `codex-cli 0.177.3` | **PASS** (`hc` backend) | **4 / 4** | `74,542 ms` | `created=4, removed=4, retained=0, errors=0` |
| Combined run (`--host all --client codex`) | Both hosts above | `codex-cli 0.177.3` | **PASS** (exit `0`) | **8 / 8** | `158,014 ms` | `created=8, removed=8, retained=0, errors=0` |

> [!NOTE]
> **Herdr.app GUI honesty note**: `herdr-app status` reported `no Herdr window at ~/.config/herdr-app/herdr-app.sock: Connection refused (os error 61)`. Therefore the `hc` pass verifies the `herdr-core` (`hc 0.1.23`) backend path using an isolated `HC_SESSION` + scratch XDG directory; Herdr.app GUI window integration remains **UNVERIFIED** while no GUI window is open.

---

## 2. Live Execution Command & Isolation Guardrails

- **Command**:
  ```bash
  ./scripts/patmat selftest --host all --client codex --yes --timeout 180 --json
  ```
- **Run ID**: `st_6b55a65f09931f6192ae4e03a352f4d9`
- **Persisted redacted report**: `~/.local/state/patmat/selftest/st_6b55a65f09931f6192ae4e03a352f4d9/report.json` (mode `0600`)
- **Cost notice & confirmation**: Printed upfront cost notice (`host: all`, `client: codex`, `combinations: 2`, `isolated test sessions: 6`, cleanup policy); authorized explicitly via `--yes` (`cost_confirmed: true`).
- **Isolation (`isolated_workdir_with_existing_auth`, per Q27)**:
  - Each combination created a private temp workspace (`/private/tmp/patmat-selftest-6b55a65f-<host>-codex/`, mode `0700`) with its own `work/`, `bin/patmat` wrapper pointing directly to the worktree's release `patmat-rs`, and `resources.json` manifest.
  - Each Codex process ran with `--no-daemon -s read-only -a never -C <work_dir> -c check_for_update_on_startup=false -c model_reasoning_effort="low"`, in-memory `-c mcp_servers.patmat.command="<workspace>/bin/patmat"`, and explicit per-tool MCP approval overrides (`mcp_servers.patmat.tools.{who,card,ask,reply,tell,get_result,doctor}.approval_mode="approve"`).
  - Existing user Codex login (`Logged in using ChatGPT`) was reused read-only; `~/.codex/config.toml` and `~/.local/bin/patmat` were **NEVER modified**.
  - User's live `herdr` `default` session and default `herdr-core` (PID `23039`) were **NEVER touched**.

---

## 3. Live Scenario Evidence

### 3.1 `herdr 0.9.5` + `codex-cli 0.177.3`

- **Isolated session**: `herdr/patmat-selftest-6b55a65f` (warmed up 3 fresh Codex panes until all 3 reported host-verified `herdr:codex` `agent_session.value` UUIDs, per ruling #82 §②).
- **Nonce**: `8aab26fbbe1fbd45`
- **Observation**: `herdr 0.9.5` (manifest `codex.toml 2026.10.11.1`) did not report `working` within 5s for `codex-cli 0.177.3`, so `herdr agent prompt --wait` returned `agent_prompt_stalled` even though Codex received and executed every prompt. Per Q17 and ruling #82 §③, `patmat` honestly recorded `delivery_state: "unknown"` (exit `7`, zero automatic retries), extracted the durable `request_id`, verified the real Codex explicit `reply`, verified visible first-reply appearance in the originating pane, and confirmed independent `patmat result <id>` re-query returned exit `0` (`delivery: "unknown"`, `answer: "answered"`, `acceptance: "unverified"`).

| Scenario | Status | Ask ID(s) | Marker(s) | Expected -> Observed Target | Delivery State | First Reply Location | Re-query Location | Reply SHA-256 (prefix) | Order / Notes | Duration |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `round_trip_initiate` | **pass** | `selftest-a-9e9a9e17d3bcf204e2976122d9f7f8d3` | `PM1-st_6b55a65f09931f6192ae4e03a352f4d9-s1-a2r-8aab26fbbe1fbd45` | `selftest-r@w1:p3` -> `selftest-r@w1:p3` | `unknown` | `herdr/patmat-selftest-6b55a65f/w1:p1` | `herdr/patmat-selftest-6b55a65f/w1:p1` | `2decd7dff9fc1c56…` | Real Codex `selftest-a` initiated via MCP `ask`; `selftest-r` replied via MCP `reply` | `15,750 ms` |
| `round_trip_receive` | **pass** | `selftest-r-31e6bdd4fb83655926691803dc700f66` | `PM1-st_6b55a65f09931f6192ae4e03a352f4d9-s2-r2a-8aab26fbbe1fbd45` | `selftest-a@w1:p1` -> `selftest-a@w1:p1` | `unknown` | `herdr/patmat-selftest-6b55a65f/w1:p3` | `herdr/patmat-selftest-6b55a65f/w1:p3` | `cd288471c46fa210…` | Opposite direction; real Codex `selftest-a` received & replied by ID | `13,209 ms` |
| `concurrent_reverse_order` | **pass** | A: `selftest-a-86faea55181742ef8420ed3228e008fa`<br>B: `selftest-b-f02d9a3fb4ed3487e6f9b2cdd999094a` | `…-s3a-a2r-8aab26fbbe1fbd45`, `…-s3b-b2r-8aab26fbbe1fbd45` | `selftest-r@w1:p3` -> `selftest-r@w1:p3` | `unknown` | A: `…/w1:p1`<br>B: `…/w1:p2` | A: `…/w1:p1`<br>B: `…/w1:p2` | A: `ab27d0e850131a0a…`<br>B: `44cd57dbcc5ea333…` | Reverse order `["selftest-b", "selftest-a"]`; zero cross-wire; peer `get_result` blocked (`not_authorized`) | `18,401 ms` |
| `stop_waiter_reconnect` | **pass** | `selftest-a-39f9de388599ec24e0b3a3b946794260` | `PM1-st_6b55a65f09931f6192ae4e03a352f4d9-s4-a2r-8aab26fbbe1fbd45` | `selftest-r@w1:p3` -> `selftest-r@w1:p3` | `unknown` | `herdr/patmat-selftest-6b55a65f/w1:p1` | `herdr/patmat-selftest-6b55a65f/w1:p1` | `63c35495ccd8f0e0…` | Fresh reconnected IPC client retrieved saved reply | `8,195 ms` |

### 3.2 `hc 0.1.23` (`herdr-core` backend) + `codex-cli 0.177.3`

- **Isolated core**: `HC_SESSION=patmat-selftest-6b55a65f`, short scratch XDG dir `/private/tmp/pmst-6b55a65f/` (`notes = false`, `draft_wait = 0`).
- **Nonce**: `9dbe7bb060aaf661`
- **Observation**: `hc 0.1.23` reported `reported: true`, clean OSC 7501 `idle -> working -> done` transitions, `delivery_state: "delivered"` on all 4 scenarios, and stable `foreground.pid` incarnations.

| Scenario | Status | Ask ID(s) | Marker(s) | Expected -> Observed Target | Delivery State | First Reply Location | Re-query Location | Reply SHA-256 (prefix) | Order / Notes | Duration |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `round_trip_initiate` | **pass** | `selftest-a-afc2c6a1f98228025f5f2752bf333bb5` | `PM1-st_6b55a65f09931f6192ae4e03a352f4d9-s1-a2r-9dbe7bb060aaf661` | `selftest-r@t3` -> `selftest-r@t3` | `delivered` | `hc/patmat-selftest-6b55a65f/t1` | `hc/patmat-selftest-6b55a65f/t1` | `832acc9fd4a8c74c…` | Real Codex `selftest-a` initiated via MCP `ask`; `selftest-r` replied via MCP `reply` | `39,237 ms` |
| `round_trip_receive` | **pass** | `selftest-r-5f35b3577f016e68aa6fded19ea08c1c` | `PM1-st_6b55a65f09931f6192ae4e03a352f4d9-s2-r2a-9dbe7bb060aaf661` | `selftest-a@t1` -> `selftest-a@t1` | `delivered` | `hc/patmat-selftest-6b55a65f/t3` | `hc/patmat-selftest-6b55a65f/t3` | `174b59101982be4d…` | Opposite direction; real Codex `selftest-a` received & replied by ID | `11,874 ms` |
| `concurrent_reverse_order` | **pass** | A: `selftest-a-589fbc6e96277cf652bf1f8c63edae95`<br>B: `selftest-b-bd1aa740f7021f24b6fae5030a73aa2e` | `…-s3a-a2r-9dbe7bb060aaf661`, `…-s3b-b2r-9dbe7bb060aaf661` | `selftest-r@t3` -> `selftest-r@t3` | `delivered` | A: `…/t1`<br>B: `…/t2` | A: `…/t1`<br>B: `…/t2` | A: `25274db40c2056a3…`<br>B: `aae346753aec432f…` | Reverse order `["selftest-b", "selftest-a"]`; zero cross-wire; peer `get_result` blocked (`not_authorized`) | `10,181 ms` |
| `stop_waiter_reconnect` | **pass** | `selftest-a-ee58526e0e0fce88ca481ae46724b6d0` | `PM1-st_6b55a65f09931f6192ae4e03a352f4d9-s4-a2r-9dbe7bb060aaf661` | `selftest-r@t3` -> `selftest-r@t3` | `delivered` | `hc/patmat-selftest-6b55a65f/t1` | `hc/patmat-selftest-6b55a65f/t1` | `2c655b218624cea2…` | Stopped active waiter before reply; fresh reconnected client retrieved saved reply | `6,534 ms` |

---

## 4. Real Interoperability Bugs Found & Fixed During Live Verification

1. **`hc 0.1.23` isolated-core socket routing (`crates/patmat-host/src/hc.rs`)**:
   - Observed: `hc 0.1.23` CLI ignores `HC_TERMINAL_SOCKET` alone and falls back to the default core unless `HC_SOCKET` is also set.
   - Fix: `HcAdapter` now sets both `HC_TERMINAL_SOCKET` and `HC_SOCKET` to `session.endpoint` whenever an explicit core socket is present.
2. **`herdr 0.9.5` + `codex 0.177.3` `herdr:codex` `agent_session` caller resolution & incarnation hardening (Ruling #82; `crates/patmat-host/src/herdr.rs`, `crates/patmat-store/src/lib.rs`, `crates/patmat/src/daemon/handlers/{ask,reply}.rs`)**:
   - Observed: `herdr 0.9.5` (`codex.toml 2026.10.11.1`) keeps `agent_status: "idle"` during a `codex 0.177.3` turn, but `herdr:codex` v10 reports the exact Codex thread UUID in `agent_session`. Additionally, freshly started Codex panes initially carry only `terminal_id` without `agent_session` until turn 1.
   - Fix per Ruling #82:
     - `resolve_codex_caller` now resolves unique, strictly validated `herdr:codex` `agent_session` bindings even when `idle`, after scanning ALL candidates and rejecting same-pane, cross-pane, duplicate, or malformed conflicts (`IdentityAmbiguous`).
     - Bare `terminal_id` without verified `agent_session` on `herdr` Codex panes yields `identity_verified = false` (read-only discovery; rejects `ask`/`reply` with `IdentityUnverified`), never promoting `host_terminal` -> `host_session` in-place.
     - Verified Codex incarnations bind `v1:<terminal_id>:<session_uuid>` so both `/new` and terminal replacement fail closed with `StaleInstance`.
     - Fixed stale-snapshot reconciliation race in `ask.rs`/`reply.rs`, added Transaction A live-instance verification in `patmat-store`, and tightened `herdr.rs` exit-0 receipt parsing.
3. **Full-screen TUI status-bar anchoring in `selftest::screen_delta`**:
   - Observed: Anchoring on the last non-empty line of a pre-scenario TUI capture matched Codex's static bottom footer (`← for agents · ? for shortcuts`) and sliced off newly rendered replies above it.
   - Fix: `screen_delta` returns the appended suffix for append-only buffers and otherwise inspects the full refreshed screen for freshly generated 128-bit `ask_id` + 64-bit random `reply_token` values.

---

## 5. Post-Run Cleanup Proof

Verified immediately after completing `st_6b55a65f09931f6192ae4e03a352f4d9` and stopping our test daemon (`./scripts/patmat daemon stop`):

- `herdr session list --json`: ONLY pre-existing `default` session (`running: true`); zero `patmat-selftest-*` sessions remain.
- `hc server status --json`: default `herdr-core` untouched at PID `23039` (`id: 7fc56237800ad9be2241337f9e185e84`, `live: 0`, `uptime_ms: 52484012`); isolated core `patmat-selftest-6b55a65f` stopped and removed.
- `/private/tmp/pmst-*` and `/private/tmp/patmat-selftest-*`: zero lingering directories.
- `pgrep -fl patmat-rs`: clean (`0 patmat-rs processes`).
- `readlink ~/.local/bin/patmat`: unchanged (`/Users/nineofour/pat-mat/scripts/patmat`); `~/.codex/config.toml` untouched.

---

## 6. Reuse Notes for Downstream Issues (#14, #15, #20)

- **#14 (`agy`, `claude`, `grok` CLI)**: Run `patmat selftest --host <herdr|hc|all> --client <agy|claude|grok> --yes --json`. The harness automatically creates isolated temp workspaces, `bin/patmat` wrappers, isolated `herdr` sessions / `hc` cores, unique markers/tokens, verifies all 4 Q27 scenarios, and cleans up only its own resources. Extend `build_selftest_client_args` if any client needs non-mutating MCP/approval flags similar to Codex's `-c mcp_servers.patmat.*`.
- **#15 (`dsh` CLI)**: `patmat selftest --host <herdr|hc> --client dsh --yes --json` currently reports `status: "skip"`, `reason_code: "blocked"` (exit `13`) with zero host mutations per Q25 until #15 lands the daemon-held ACP stdio adapter.
- **#20 (Phase 1 Acceptance)**: This report + persisted `~/.local/state/patmat/selftest/st_6b55a65f09931f6192ae4e03a352f4d9/report.json` provides complete same-version evidence for `codex 0.177.3` on `herdr 0.9.5` and `hc 0.1.23` (`herdr-core` backend; Herdr.app GUI explicitly noted as unverified).
