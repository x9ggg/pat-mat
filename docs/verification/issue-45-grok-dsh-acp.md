# Issue #45 · Grok Build (`grok`) Auto-Result Collection & DeepSeek (`dsh`) ACP Formal Execution Verification Report

> **Scope**: Wire Phase 3 unified turn auto-result collection (established in `#43`, ADR 0007) into both Grok Build (`grok`) and DeepSeek Harness CLI (`dsh`); promote DeepSeek `dsh --profile acp` from isolated selftest to formal production execution across BOTH `herdr` and `hc` for BOTH independent Main Agents (`start_agent`) and parent-managed Sub-Agents (`spawn dsh`) strictly over ACP with ZERO pane text/key injections; separate `dsh` execution-side lifecycle from Daemon lifecycle via `#47`'s `ExecutionReattachRegistry` / `ExecutionReattachVerifier` seam (ADR 0009); enforce verified role/host cleanup protecting replacement instances; and honestly record live-host / live-LLM continuity gaps for `#46`/`#52`/`#53` (DeepSeek Desktop remains separately verified).
> **Date**: `2026-12-18` (UTC)
> **Local CLI Versions Observed Read-Only (zero paid LLM calls, zero dotfile mutations)**:
> - Grok Build: `grok 1.0.112 (87734434fd21)` (`/Users/nineofour/.local/bin/grok`)
> - DeepSeek Harness CLI: `dsh 0.2.2-rc.5` (`/opt/homebrew/bin/dsh`)
> **Redaction**: Zero credentials, API keys, tokens, private prompts, raw transcripts, or terminal screens are persisted; only structural schemas, sanitized deterministic fixtures, test identifiers, outcomes, and explicit environment gap statuses are recorded.

---

## 1. Executive Summary (Independent Status by CLI & Verification Layer)

| Target | Observed Local Version | Automated Real-Schema Unit & E2E Proof | Live Host / Paid Live LLM Proof (Handed Off to `#46`/`#52`/`#53`) |
| --- | --- | --- | --- |
| Grok Build (`grok`) Auto-Result Collection | `grok 1.0.112 (87734434fd21)` | **PASS** — `patmat-core::grok_transcript::tests` (7/7), `grok_dsh_acp_integration::grok_management_dispatch_outcomes_and_format_specific_failures`, `grok_dsh_acp_integration::grok_parent_child_continuous_turns_reconciliation_and_notifications`, plus `#43`/`#44` regression suites | **UNVERIFIED / DEFERRED (NOT SUBSTITUTED)** — Paid live LLM turns against real `grok` API credits are intentionally prohibited during automated `#45` implementation and deferred to user-authorized live `#46`/`#52`/`#53` acceptance. |
| DeepSeek CLI (`dsh`) ACP Formal Execution (`herdr` & `hc`, Main Agent & Sub-Agent) | `dsh 0.2.2-rc.5` | **PASS** — `patmat-core::dsh_transcript::tests` (5/5), `patmat::daemon::dsh::bridge::tests` (1/1), `dsh_acp_integration` (25/25 including read-only `real_dsh_022_readonly_in_memory_credential_provider_synthetic_validation`), `grok_dsh_acp_integration::dsh_formal_dual_role_herdr_and_hc_full_lifecycle_acp_only`, `grok_dsh_acp_integration::dsh_cross_restart_reattach_completed_blocked_and_continuity_gaps_herdr_and_hc` | **UNVERIFIED / DEFERRED (NOT SUBSTITUTED)** — Live `herdr`/`hc` real-host launch + paid live DeepSeek model inference + real-host daemon restart reattach with live `dsh 0.2.2-rc.5` API calls are intentionally prohibited during automated `#45` implementation and deferred to user-authorized `#46`/`#52`/`#53` acceptance. |
| DeepSeek Desktop | *(Separately verified)* | **OUT OF SCOPE FOR #45** — DeepSeek Desktop remains independently verified on its own management-client track; `#45` does NOT substitute CLI/ACP results for DeepSeek Desktop. | Tracked separately under Desktop MCP verification (`#34`–`#37`, `#52`/`#53`). |

> [!IMPORTANT]
> **Non-substitution boundary**:
> - Automated sanitized fixtures (`fake_acp_peer.mjs` + stateful mock `herdr`/`hc` hosts + real `patmat-rs` daemon & `dsh-bridge`) prove all protocol, authorization, isolation, lifecycle-separation, cross-restart reattach, and fail-closed invariants deterministically without spending API credits.
> - They NEVER substitute for real-host / paid live LLM acceptance tests in `#46`/`#52`/`#53`, nor does `selftest` substitute for formal `start_agent` / `spawn dsh` execution (all `#45` formal tests launch strictly via `start_agent --kind dsh` and `spawn dsh`).

---

## 2. Read-Only Real Schema Grounding (`grok 1.0.112` & `dsh 0.2.2-rc.5`)

### 2.1 Grok Build (`grok 1.0.112`)
- **Paths**:
  - `<grokHome>/sessions/<url-encoded-cwd>/<session-id>/` (`GROK_HOME` forwarded in `DAEMON_ENV_ALLOWLIST`, defaulting to `$HOME/.grok`)
  - `summary.json`: `{ "info": { "id": "<uuid>", "cwd": "/abs/path" }, "session_kind": ..., "chat_format_version": 1 }`
  - `chat_history.jsonl`: line-delimited JSON entries (`system`, `user`, `reasoning`, `assistant`, `tool_result`, `backend_tool_call`, optional `error`)
  - `events.jsonl`: turn lifecycle events (`turn_started` with `session_id`/`turn_number`/`conversation_message_count`, `turn_ended` with `outcome: "completed" | "error" | "cancelled"`)
  - `updates.jsonl` & `resume_status.json`: nested subagent/background task tracking (`subagent_spawned`/`subagent_finished`, `background`, `monitors`)
  - `subagents/<subagent-id>/`: strictly excluded from parent matching.
- **Fail-closed invariants**:
  - Ignores bootstrap `<user_info>` / `<system-reminder>`, `reasoning`, `tool_result`, `backend_tool_call`, and interim narration on `assistant` entries carrying `tool_calls`.
  - Keeps pending nested/background tasks (`subagent_spawned` without `subagent_finished`, or non-empty `resume_status.json` `background`/`monitors`) `InProgress` until wakeup + final tool-free assistant output.
  - Fails closed (`unmatched`) on truncation below `baseline_offset`, format/schema drift, duplicate trailing final entries, and same-directory multi-instance ambiguity without verified `session_id` — NEVER backfilling stale text, and keeping explicit `patmat reply` open.

### 2.2 DeepSeek Harness CLI (`dsh 0.2.2-rc.5`, `--profile acp`)
- **Formal dual-role ACP execution (`herdr` & `hc`)**:
  - Independent Main Agent via `start_agent --host herdr|hc --kind dsh` (zero `spawn_relations` / `spawn_reservations`, `--no-parent` on `hc`, new tab on `herdr`).
  - Parent-managed Sub-Agent via `spawn dsh` (verified parent ownership, sub-agent quota accounting, `HC_TERMINAL_ID` on `hc`).
  - Strict ACP-only I/O: launch, identity (`who` / `manage who` / `me`), `send_message` / `ask_agent` / `ask` / explicit `reply`, follow-up turns, `rename_agent`, `steer` (`awaiting_reply` over ACP; truthful single-in-flight `unsupported` while `working`), approval block (`peek`/`peek_agent`, ZERO auto-approval), authorized `answer`/`answer_dialog` over ACP JSON-RPC, `interrupt_agent`/`stop` via ACP `session/cancel` preserving session, auto-result collection (`dsh_acp_events`), and verified `dismiss` cleanup.
  - Hard safety invariants: `pane_writes.log == 0` (`pane send/keys/read_screen == 0`), unmanaged raw `dsh` panes stay excluded from ordinary rosters and fail closed (`ClientUnsupported`, exit 12) on pane control, per-instance `0700` `dsh-homes/dh-*` isolation (`$HOME/.dsh` untouched), and zero secret/body persistence in `exec-handles/*.json` or SQLite.
- **Cross-restart execution lifecycle separation (ADR 0009, `#47` seam)**:
  - Detached `patmat-rs dsh-bridge --reattach-socket <private-0600-sock>` holds `dsh.stdin`/`dsh.stdout` across Daemon disconnects, manual `patmat daemon stop`, and fresh Daemon restarts without introducing a second scheduler, auto-approval, synthetic `reply`, or disk persistence of prompts/bodies.
  - On startup, `DshStartupReattachVerifier` (`impl ExecutionReattachVerifier`) verifies OS PID/start-time/PPID, bridge socket safety & live `probe`, SQLite `instances` binding continuity, and live `herdr`/`hc` host terminal continuity; performs generation-fenced reattach (`new_daemon_generation > last_daemon_generation`); restores `AcpClient::start_reattached` + `ManagedDshSession`; collects buffered `CompletedWhileDetached` auto-results immediately; exposes `BlockedWhileDetached` pending approvals for authorized `peek` + `answer`; and emits explicit `ContinuityGap` with `allow_silent_redispatch == false` on any mismatch (never recreating sessions, re-dispatching, or touching replacement processes).

---

## 3. Acceptance Coverage Matrix

| Issue #45 Requirement | Automated Verification Evidence |
| --- | --- |
| **AC1 (Grok & `dsh` auto-result collection)** | `patmat-core::{grok_transcript,dsh_transcript,results}::tests` (12/12); `grok_dsh_acp_integration::{grok_management_dispatch_outcomes_and_format_specific_failures, grok_parent_child_continuous_turns_reconciliation_and_notifications, dsh_formal_dual_role_herdr_and_hc_full_lifecycle_acp_only}` |
| **AC2 (`dsh` ACP formal execution on `herdr` & `hc`, Main Agent & Sub-Agent, zero pane injection)** | `grok_dsh_acp_integration::dsh_formal_dual_role_herdr_and_hc_full_lifecycle_acp_only` (BOTH `herdr` & `hc`, BOTH `start_agent --kind dsh` & `spawn dsh`, `pane_writes.log == 0`, credential canary scan across `exec-handles/*.json` & SQLite) + `dsh_acp_integration` (25/25) |
| **AC3 (`dsh` execution lifecycle separated from Daemon across stop/restart; `CompletedWhileDetached`, `BlockedWhileDetached`, exact 1 execution, negative `ContinuityGap`)** | `patmat::daemon::dsh::bridge::tests` (1/1) + `grok_dsh_acp_integration::dsh_cross_restart_reattach_completed_blocked_and_continuity_gaps_herdr_and_hc` (BOTH `herdr` & `hc`, BOTH roles, manual `daemon stop` + restart, `prompt_received == 4` exact 1 execution per turn, tampered `acp_session_id` / `active_request_id` / replaced terminal / killed process all `ContinuityGap` with `allow_silent_redispatch == false`) |
| **AC4 (Verified role/host cleanup protecting replacement instances + honest external gap report)** | `grok_dsh_acp_integration` replacement-instance tests on BOTH `herdr` & `hc` (`dismiss --force` and `ContinuityGap` both leave unrelated replacement `sleep` PID alive) + Section 1 & Section 4 of this report |

---

## 4. Explicit Remaining External / Environment Gaps (For `#46` / `#52` / `#53`)

1. **Paid Live Grok Build (`grok 1.0.112`) Turn Verification**: Local binary `grok 1.0.112` was inspected read-only; no live paid Grok API turns were executed. Live Grok end-to-end auto-result confirmation against real `grok` model calls is handed off to `#46`/`#52`/`#53`.
2. **Paid Live DeepSeek (`dsh 0.2.2-rc.5`) + Real Live `herdr`/`hc` Host Continuity**: Local binary `dsh 0.2.2-rc.5` was verified read-only (including synthetic in-memory credential-provider check in `dsh_acp_integration`); no live paid DeepSeek API calls and no real interactive `herdr`/`hc` desktop/daemon restart continuity run were executed in this sandbox. Handed off to `#46`/`#52`/`#53`.
3. **DeepSeek Desktop**: Remains tracked and verified independently of `dsh` CLI ACP execution.
4. **Scope Boundary Preserved**: `#45` did not alter `#38`'s `close_agent` implementation or catalog entry (`#38` was integrated separately onto `phase3-integration` at `3f0d03b`).
