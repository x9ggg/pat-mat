# Issue #44 · AGY (`agy`) & Claude Code (`claude`) Automatic Result Collection Verification Report

> **Scope**: Wire Phase 3 unified turn auto-result collection (established in `#43`, ADR 0007) into both Antigravity CLI (`agy`) and Claude Code (`claude`), verify management dispatch (`send_message`) and parent-child continuous turns (`spawn` / `ask <child>`) separately for each CLI while keeping explicit `ask`/`ask_agent`/`reply` intact, cover all outcome/reconciliation/notification invariants and format-specific failure samples, and independently record `#14` / unpaid live-CLI environment gaps without substituting one CLI's results for another.
> **Date**: `2026-12-18` (UTC)
> **Local CLI Versions Observed Read-Only (zero paid LLM calls, zero dotfile mutations)**:
> - Antigravity CLI: `agy 1.6.0`
> - Claude Code: `2.1.346 (Claude Code)`
> **Redaction**: Zero credentials, tokens, private prompts, raw transcripts, or terminal screens are persisted; only structural schemas, sanitized deterministic fixtures, test identifiers, outcomes, and explicit environment gap statuses are recorded.

---

## 1. Executive Summary (Independent Status by CLI & Verification Layer)

| CLI | Observed Local Version | Automated Real-Schema Unit & E2E Proof | Live Paid CLI Turn Proof (Issue #14 / #52 Gap Tracking) |
| --- | --- | --- | --- |
| Antigravity CLI (`agy`) | `1.6.0` | **PASS** — `patmat-core::agy_transcript::tests` (6/6), `patmat-store::results::tests` (1/1 RO `conversation_summaries.db`), `agy_claude_auto_result_integration` AGY E2E suites (2/2), plus `#43` `shared_turns_results_integration` (6/6) | **UNVERIFIED / BLOCKED (NOT SUBSTITUTED)** — Two independent blockers: (1) `#14` fail-closed preflight block (`unsafe_configuration`: shared `~/.gemini/antigravity-cli/settings.json` & `~/.gemini/config/config.json` carry permission-widening overrides; see [issue-14-other-clis.md](./issue-14-other-clis.md)); (2) paid live LLM runs are intentionally prohibited during automated `#44` implementation (deferred to user-authorized `#52`/`#53` acceptance). |
| Claude Code (`claude`) | `2.1.346 (Claude Code)` | **PASS** — `patmat-core::claude_transcript::tests` (5/5), `agy_claude_auto_result_integration` Claude E2E suites (2/2), plus `#43` `shared_turns_results_integration` (6/6) | **UNVERIFIED / DEFERRED (NOT SUBSTITUTED)** — Two independent blockers: (1) `#14` historical subscription billing past-due / explicit user deferral of live Claude runs (see [issue-14-other-clis.md](./issue-14-other-clis.md)); (2) paid live LLM runs are intentionally prohibited during automated `#44` implementation (deferred to user-authorized `#52`/`#53` acceptance). |

> [!IMPORTANT]
> **Non-substitution boundary**: Passing automated sanitized real-schema fixtures for `agy`, `claude`, or `codex` NEVER substitutes for live paid CLI verification, and neither `agy`, `claude`, nor `codex` substitutes for another CLI. Live `#14` / `#52` gaps for `agy` and `claude` remain explicitly tracked above.

---

## 2. Read-Only Real Schema Grounding (Local `agy 1.6.0` & `claude 2.1.346`)

Structural JSONL schemas were verified read-only against local `agy 1.6.0` and `claude 2.1.346` stores without modifying user files or invoking any model calls:

### 2.1 Antigravity CLI (`agy 1.6.0`)
- **Paths**:
  - `<appDataDir>/brain/<conversation-id>/.system_generated/logs/transcript_full.jsonl` (untruncated; preferred when present; `source = "agy_transcript_full_jsonl"`)
  - `<appDataDir>/brain/<conversation-id>/.system_generated/logs/transcript.jsonl` (compact; truncated fields listed in `"truncated_fields": ["content" | "thinking" | "tool_calls"]`; `source = "agy_transcript_jsonl"` when untruncated)
  - Optional metadata (strictly read-only): `conversation_summaries.db` (`workspace_uris`, `status` = `CASCADE_RUN_STATUS_IDLE` / `CASCADE_RUN_STATUS_RUNNING`, `parent_conversation_id`, `nesting_depth`, `not_fully_idle`) and `history.jsonl` (`conversationId`, `workspace`).
- **Observed step types & statuses**:
  - `USER_INPUT` (`status: "DONE"`, `source: "USER_EXPLICIT"`): user turn boundary containing `input_marker`.
  - `PLANNER_RESPONSE` (`status: "DONE" | "CANCELED" | "ERROR"`, optional `thinking`, optional `content`, optional `tool_calls: [{name, args}]`, optional `truncated_fields`): tool-calling steps (even when carrying interim `content`) are interim narration; only tool-free `status: "DONE"` responses yield final text or `no_output`; `CANCELED` maps to `interrupted`; `ERROR` maps to `failed`.
  - `GENERIC` (`status: "DONE" | "RUNNING" | "ERROR"`): tool/command/subagent execution records (never assistant output; `status: "RUNNING"` keeps the turn `InProgress` until a subsequent `SYSTEM_MESSAGE` completion wakeup and follow-up final `PLANNER_RESPONSE`).
  - `SYSTEM_MESSAGE`: background task / subagent completion wakeups (never matched as user turn input or final answer).
  - `ERROR_MESSAGE`: fatal turn error (`failed`).
  - `CHECKPOINT`: compaction summary (ignored).
  - Empirically verified across 80 local `agy` transcripts: `0` duplicate `step_index` values and `0` `truncated_fields` lines in `transcript_full.jsonl`.

### 2.2 Claude Code (`claude 2.1.346 (Claude Code)`)
- **Paths**:
  - `<claudeConfigDir>/projects/<encoded-cwd>/<session-id>.jsonl` (`source = "claude_project_jsonl"`)
  - Nested subagent transcripts live under `<session-id>/subagents/*.jsonl` with `isSidechain: true` / `agentId` (strictly excluded from parent matching).
- **Observed entry types & streaming shape**:
  - `type: "user"` (`isSidechain != true`, `isMeta != true`): user turn input when carrying user text (string or `text` blocks); `tool_result`-only `user` entries resolve `pending_tool_use_ids` without breaking the turn; `[Request interrupted by user]` maps to `interrupted`; `promptSource: "system"` / `<task-notification>` entries wake pending background delegations without ending the turn.
  - `type: "assistant"` (`isSidechain != true`, empty `agentId`): multi-line API messages share `message.id` across `thinking`, `text`, and `tool_use` blocks; `stop_reason: "tool_use"` (including interim narration text) is never final output; `Agent`/`Task` tool uses with `run_in_background: true` keep the turn `InProgress` even before `turn_duration` flushes; `stop_reason: "end_turn"` with non-empty `text` (and no pending tools/background agents) yields `final_answer` or `clarification`; `isApiErrorMessage: true` (`billing_error`, `rate_limit`, `server_error`) or `stop_reason: "refusal"` yields `failed`; `stop_reason: "max_tokens"` fails closed as `unmatched` (`truncated_max_tokens`).
  - `type: "system"` (`subtype: "turn_duration"`): authoritative `durationMs` and `pendingBackgroundAgentCount` (`> 0` keeps the turn `InProgress` and clears interim pause text/duration).
  - Empirically verified across 80 local `claude` sessions: `0` duplicate `uuid`s, `0` multi-text `end_turn` lines sharing a `message.id`, and `0` back-to-back `end_turn` messages without intervening tool cycles.

---

## 3. Separate Coverage Matrix (`agy` vs `claude`)

| Verification Requirement (#44 AC) | AGY (`agy`) Evidence | Claude Code (`claude`) Evidence |
| --- | --- | --- |
| Explicit `ask` & `ask_agent` never auto-complete; explicit `reply` preserved | `agy_management_dispatch_and_format_specific_failures` (peer `ask` + `manage ask` stay `pending` / `explicit_reply`, completed via `patmat reply`) | `claude_management_dispatch_and_format_specific_failures` (peer `ask` + `manage ask` stay `pending` / `explicit_reply`, completed via `patmat reply`) |
| Management `send_message` auto-result by instance, `input_marker`, turn & `baseline_offset` | `agy_management_dispatch_and_format_specific_failures` (`agy_transcript_full_jsonl`, stale Turn 0 excluded, adjacent same-dir convo & nested subagent excluded) | `claude_management_dispatch_and_format_specific_failures` (`claude_project_jsonl`, stale Turn 0 excluded, adjacent same-dir session & `subagents/` + inline `isSidechain` excluded) |
| Parent-child continuous turns (`spawn` initial prompt + `ask <child>`) | `agy_parent_child_continuous_turns_reconciliation_and_notifications` (`spawn agy --prompt` Turn 1 + `ask agy-child` Turns 2–5) | `claude_parent_child_continuous_turns_reconciliation_and_notifications` (`spawn claude --prompt` Turn 1 + `ask claude-child` Turns 2–5) |
| Tool noise, interim narration & still-running delegations stay `InProgress` | `agy_transcript::tests::still_running_delegation_stays_in_progress_until_wakeup_and_final_response` + AGY E2E (`GENERIC RUNNING` + waiting narration -> `SYSTEM_MESSAGE` wakeup -> final output) | `claude_transcript::tests::still_running_delegations_and_thinking_only_stream_stay_in_progress` + Claude E2E (`tool_use` narration + `Agent run_in_background:true` + `pendingBackgroundAgentCount:1` -> `<task-notification>` wakeup -> multi-line `end_turn`) |
| Clarification, NoOutput, Failed, Interrupted + real source & elapsed time | AGY unit + E2E (`clarification`, `no_output` + explicit fallback, `ERROR_MESSAGE` `failed`, `CANCELED` `interrupted`, `transcript_source: agy_transcript_full_jsonl`, `turn_duration_ms`, `elapsed_ms`) | Claude unit + E2E (`clarification`, `no_output` + explicit fallback, `isApiErrorMessage` `failed`, `[Request interrupted by user]` `interrupted`, `transcript_source: claude_project_jsonl`, `turn_duration_ms`, `elapsed_ms`) |
| Format-specific failure samples -> `unmatched` + explicit `reply` preserved | Truncated compact `transcript.jsonl` (`truncated_fields: ["content"]` without full sibling), duplicate trailing `step_index`, non-string `content` format drift, corrupt middle line, truncated below baseline, same-dir multi-instance unverified ambiguity | Truncated `stop_reason: "max_tokens"`, duplicate trailing `end_turn` / replayed prior `message.id`, unknown `stop_reason` / content block format drift, corrupt middle line, truncated below baseline, same-dir multi-instance unverified ambiguity |
| Early pull/wait suppression, bystander non-consumption & late correction (both orders, no double-advance) | AGY parent-child E2E: Turn 1 early wait suppresses notification (`0` pushes), Turn 2 `manage tasks`/`manage result` bystander does not consume (`1` push to parent), Turn 3 clarification still notifies, Turn 4 late correction supersedes without harming active Turn 5, Turn 5 explicit-first preserves discrepancy without overriding explicit reply | Claude parent-child E2E: Turn 1 early wait suppresses notification (`0` pushes), Turn 2 `manage tasks`/`manage result` bystander does not consume (`1` push to parent), Turn 3 clarification still notifies, Turn 4 late correction supersedes without harming active Turn 5, Turn 5 explicit-first preserves discrepancy without overriding explicit reply |

---

## 4. Verification Commands & Gates Executed

1. `cargo test -p patmat-core -- agy_transcript::tests claude_transcript::tests codex_transcript::tests results::tests`
2. `cargo test -p patmat-store -- results::tests`
3. `cargo test -p patmat --features test-support --test shared_turns_results_integration --test agy_claude_auto_result_integration`
4. `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
5. `/bin/bash tests/run.sh`

*(Exact post-merge pass counts recorded in the final commit/delivery summary after running all five gates on the merged `phase3/issue-44` tree.)*
