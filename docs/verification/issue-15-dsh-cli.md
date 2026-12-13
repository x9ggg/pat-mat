# Issue #15 Verification Report — DeepSeek CLI (`dsh 0.2.2-rc.5` Daemon-Held ACP Stdio Adapter)

- **Issue**: `#15` (`[12] DeepSeek CLI 正式接入`)
- **Client**: `dsh` CLI (`0.2.2-rc.5`, `/opt/homebrew/bin/dsh`, ACP agent `deepseek-harness-acp/0.0.1`)
- **Base Branch**: `phase1-integration` (`ad782c36a7e415b765618942ba1325dfe5c9074d`)
- **Authoritative Rulings**: Codex Ruling `#83` Part 3 (`dsh --profile acp` Daemon-held stdio adapter) & Codex Ruling `#99` (Option C: strict credential isolation — never read/copy/link `~/.dsh/.credentials.yaml`; zero-credential isolated probe on both hosts; keep `spawn dsh` disabled until real bidirectional Q&A passes).
- **Desktop Independence**: Completely separate from Issue `#18` (`deepseek-desktop`, `/Applications/DeepSeek Harness.app` `0.3.0-rc.1`). DeepSeek Desktop results **never** substitute for `#15`.
- **Live Safety Compliance**: Zero modifications to `~/.dsh/*`, `~/.dsh/profiles/*`, or `~/.dsh/.credentials.yaml`; zero touches to live `herdr` `default` session/panes or default `herdr-core` (PID `23039`); zero paid model calls executed; zero pane-input delivery (`herdr agent prompt`/`send-keys`, `hc send`/`keys`) used.

---

## 1. Per-Host Capability & Acceptance Matrix (Rulings #83 §8.8 & #99)

| Capability / Verification Item | `herdr 0.9.5` (isolated headless session) | `hc 0.1.23` Backend (`herdr-core`) | `Herdr.app` GUI |
|---|---|---|---|
| ACP `initialize` & `session/new` (`dsh 0.2.2-rc.5 --profile acp`) | **SUPPORTED** (live probe PASS) | **SUPPORTED** (live probe PASS) | UNVERIFIED (GUI not running) |
| ACP `session/new` ordinary `patmat-rs mcp` mount & live child process | **SUPPORTED** (`mcp_mounted=true`, `mcp_child_verified=true`) | **SUPPORTED** (`mcp_mounted=true`, `mcp_child_verified=true`) | UNVERIFIED (GUI not running) |
| `#15` Daemon-held host/terminal/wrapper/`dsh`/ACP binding & `who` discovery | **SUPPORTED** (live probe PASS) | **SUPPORTED** (live probe PASS) | UNVERIFIED (GUI not running) |
| Zero pane-input delivery invariant (`pane_input_writes=0`) | **SUPPORTED** (enforced & verified) | **SUPPORTED** (enforced & verified) | UNVERIFIED (GUI not running) |
| Clean `session/close` + EOF + immediate post-exit shell/terminal exclusion | **SUPPORTED** (`post_exit_excluded=true`) | **SUPPORTED** (`post_exit_excluded=true`) | UNVERIFIED (GUI not running) |
| Host-native `dsh` agent recognition (without `#15` adapter) | BLOCKED (inherited from `#5`) | BLOCKED (inherited from `#5`) | BLOCKED |
| Plain pane-input text delivery (`herdr agent prompt`/`send-keys`, `hc send`/`keys`) | **PERMANENTLY FORBIDDEN** (BLOCKED) | **PERMANENTLY FORBIDDEN** (BLOCKED) | **PERMANENTLY FORBIDDEN** |
| Offline full protocol, nested MCP non-deadlock, bidirectional Q&A, `SIGKILL` revocation, busy/permission/`delivery_unknown` (`tests/dsh_acp_integration.rs`) | **OFFLINE PASS** (4/4 integration + 5/5 unit) | **OFFLINE PASS** (4/4 integration + 5/5 unit) | N/A |
| Real model bidirectional Q&A & independent re-query (`DEEPSEEK_API_KEY` required) | **UNVERIFIED** (`authentication_unavailable`) | **UNVERIFIED** (`authentication_unavailable`) | **UNVERIFIED** (`authentication_unavailable`, GUI not running) |
| **Phase 1 CLI Acceptance (`#15` / `#20`)** | **UNVERIFIED** (`authentication_unavailable`, exit `13`) | **UNVERIFIED** (`authentication_unavailable`, exit `13`) | **UNVERIFIED** (GUI not running) |
| **Production `patmat spawn dsh` & ordinary MCP `spawn.kind.enum`** | **DISABLED** (`client_unsupported`, exit `12`) | **DISABLED** (`client_unsupported`, exit `12`) | **DISABLED** (`client_unsupported`, exit `12`) |

> **Evidence boundary**: `OFFLINE PASS` verifies the real compiled `patmat-rs` daemon, `dsh-bridge`, ordinary `patmat-rs mcp`, and `selftest` against a real Node.js fake ACP peer that spawns `patmat-rs mcp` as a child process. The live probes verify real `dsh 0.2.2-rc.5` (`deepseek-harness-acp/0.0.1`) on real `herdr 0.9.5` and real `hc 0.1.23` without paid credentials. Real paid bidirectional model Q&A remains explicitly `UNVERIFIED (authentication_unavailable)` per Ruling `#99`, and production `spawn dsh` remains `DISABLED (client_unsupported, exit 12)`.

---

## 2. Architecture & Hard Constraints Implemented

Dedicated module ownership under `crates/patmat/src/daemon/dsh/`:

- `crates/patmat/src/daemon/dsh/binding.rs`:
  - Full multi-factor binding (`BindingKey`, `DshHostBinding`): `host`, canonical `endpoint`, `host_generation`, `session_name`, `workspace_session_id`, `pane_id`, `wrapper_pid` + kernel start time, `dsh_pid` + kernel start time (`dsh_ppid == wrapper_pid`), verified executable & strictly allowlisted `["--profile", "acp"]` argv, ACP transport generation, ACP `sessionId`, and daemon `instance_id`.
  - `build_ordinary_mcp_server_spec`: emits stdio `mcpServers` without `"type"`, absolute `patmat-rs` path, `args: ["mcp"]` only (forbids `--manage`, desktop credentials, and cross-host `HERDR_*`/`HC_*` leakage).
  - `verify_host_terminal_probe` & `verify_caller_provenance`: validates live non-shell host terminal ownership (`herdr pane process-info` `result.process_info` and `hc get --json`) and kernel `LOCAL_PEERPID` ancestry under `dsh_pid` for ordinary CLI/MCP callers (spoofed env-only callers fail closed with `identity_unverified`).
- `crates/patmat/src/daemon/dsh/acp.rs`:
  - NDJSON ACP stdio client (`AcpClient`) with background reader thread, bounded transcript ring buffer (`AcpTranscriptSnapshot`), single-inflight `session/prompt` guard (`ErrorCode::Busy` rejected before writing), and zero retry on `delivery_unknown`.
  - Preserves native `session/request_permission` semantics: **never** auto-approves `allow-once`; transitions session to `blocked` and sends `{ outcome: { outcome: "cancelled" } }` only on close/cancel.
- `crates/patmat/src/daemon/dsh/lifecycle.rs`:
  - Minimal terminal-hosted launcher `patmat-rs dsh-bridge`: consumes and immediately unlinks a one-shot `0600` token file, authenticates via kernel `LOCAL_PEERPID` + token over a private `0700` Unix socket, receives isolated `DSH_HOME` and optional user-authorized `DEEPSEEK_API_KEY` strictly in memory (never written to disk, logged, or added to Daemon's env allowlist), spawns `dsh --profile acp`, preserves buffered framing bytes across the handshake boundary, and terminates immediately on EOF/child exit without lingering.
  - `DshManager`: manages launch/bind, live re-verification before every operation & delivery, ACP-only `deliver_acp` (never holds SQLite transactions across ACP calls, allowing nested MCP calls from `dsh` without self-deadlock), `close_binding`, `evict_session`, and `shutdown_all`.
- `crates/patmat/src/daemon/dsh/mod.rs` & daemon/CLI/selftest wiring:
  - Hard gate `deliver_or_host` in `ask.rs`, `reply.rs`, `tell.rs`, and `manage.rs` permanently forbids pane-input fallback for any `dsh` target.
  - `doctor.rs` honestly reports `dsh 0.2.2-rc.5` as `Unsupported` (`client_unsupported`) for ordinary `spawn` while noting the Daemon-held ACP selftest adapter.
  - `selftest.rs` implements `patmat selftest --client dsh --host <herdr|hc|all>`: enforces paid confirmation (exit `2` when declined / non-TTY without `--yes`), runs the zero-credential real `dsh` probe when `DEEPSEEK_API_KEY` is unset (`status="unverified"`, `reason_code="authentication_unavailable"`, `isolation="temporary_home"`, exit `13`), and supports the full 4-scenario Q27 run when an explicit user-authorized `DEEPSEEK_API_KEY` is supplied.

### Real-Host Interoperability Issues Found & Fixed During Live Probing

1. **Real `herdr 0.9.5` `pane process-info` envelope nesting**: real `herdr 0.9.5` wraps foreground process data under `result.process_info` (`{ "result": { "process_info": { "foreground_processes": [...], "shell_pid": ... } } }`), not directly under `result`. Fixed in `parse_herdr_process_info` with unit regression test `parses_real_herdr_095_nested_process_info_envelope` and matching mock fixture.
2. **Handshake-to-ACP stream framing race**: calling `BufReader::into_inner()` in `dsh-bridge` and `launch_and_bind` could discard an already-buffered `initialize` frame arriving immediately after `{"bound":true}\n`. Fixed by passing the `BufReader` directly into both the `dsh-bridge` stdin pump and `AcpClient::start`, eliminating the race completely across repeated `herdr` and `hc` runs.
3. **macOS `/var` -> `/private/var` canonical endpoint & incarnation source comparison**: normalized `endpoint` consistently before `upsert_workspace_session` and compared `(incarnation.kind, incarnation.value)` in `deliver_acp` so SQLite-reconstructed reply targets match live `dsh` bindings deterministically.

---

## 3. Live Zero-Credential Real `dsh 0.2.2-rc.5` Probe Evidence

Executed with `env -u DEEPSEEK_API_KEY` (zero paid API calls, zero touches to `~/.dsh/.credentials.yaml`), using the release binary compiled from `phase1-integration` (`ad782c3`):

Command:
```bash
env -u DEEPSEEK_API_KEY ./scripts/patmat selftest --host all --client dsh --yes --json
./scripts/patmat daemon stop
```

### Combined All-Host Run (`build_revision: ad782c3`)

| Field | `herdr 0.9.5` Combination | `hc 0.1.23` Combination |
|---|---|---|
| `run_id` | `st_0641322e8ce66796d45735d1c0afaea8` | `st_0641322e8ce66796d45735d1c0afaea8` |
| `daemon_id` | `d_638db358023b9d02ba8e9c2a763a244b` | `d_638db358023b9d02ba8e9c2a763a244b` |
| `host_surface` | `herdr 0.9.5 (isolated headless session)` | `hc 0.1.23 (isolated herdr-core; Herdr.app GUI not running)` |
| `client_version` | `0.2.2-rc.5` (`deepseek-harness-acp/0.0.1`) | `0.2.2-rc.5` (`deepseek-harness-acp/0.0.1`) |
| `isolation` | `temporary_home` | `temporary_home` |
| `acp_binding_and_mcp_probe` | **PASS** (`1679 ms`) | **PASS** (`1660 ms`) |
| Observed `acp_session_id` | `fcaebcf6-1c91-4ab9-b088-80263f7661e3` | `1feb9982-50b0-4a47-9aff-82363f711308` |
| Bound pane / PIDs | `pane=w1:p1`, `wrapper_pid=4298`, `dsh_pid=4299` | `pane=t1`, `wrapper_pid=4381`, `dsh_pid=4382` |
| Ordinary `patmat mcp` mount | `mcp_mounted=true`, `mcp_child_verified=true`, `model_options=2` | `mcp_mounted=true`, `mcp_child_verified=true`, `model_options=2` |
| Post-exit exclusion & pane writes | `post_exit_excluded=true`, `pane_input_writes=0` | `post_exit_excluded=true`, `pane_input_writes=0` |
| `round_trip_initiate` / `round_trip_receive` | `unverified` (`authentication_unavailable`) | `unverified` (`authentication_unavailable`) |
| Combination `status` / `reason_code` / exit | `unverified` / `authentication_unavailable` / exit `13` | `unverified` / `authentication_unavailable` / exit `13` |
| `cleanup` | `created=2, removed=2, retained=[], errors=[]` | `created=2, removed=2, retained=[], errors=[]` |

Prior standalone runs on the same implementation (pre-merge `4e98d5e`) also passed identically:
- `herdr`: `st_d01861e76ea5e6b0d5cdf70f81b37a8b` (`acp_session_id=3ce42ef7-6207-4038-9af5-807d9005ec56`, `1730 ms`, `cleanup 2/2`, exit `13`)
- `hc`: `st_60f05bcdbb1b3d558bedef101a9b06eb` (`acp_session_id=bbc18af1-e53c-4eb6-b3c2-055b3ea75e02`, `1676 ms`, `cleanup 2/2`, exit `13`)

---

## 4. Offline Automated Checks & Results

| Command | Result | Details |
|---|---|---|
| `cargo fmt --all -- --check` | PASS | Clean formatting across workspace |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | PASS | 0 warnings |
| `cargo build --locked --release --package patmat --bin patmat-rs` | PASS | Release binary compiled cleanly |
| `cargo test --locked -p patmat --features test-support --test dsh_acp_integration` | PASS | **4 passed, 0 failed** (`herdr_dsh_acp_full_protocol_nested_mcp_bidirectional_qa_and_zero_pane_input`, `hc_dsh_acp_binding_bidirectional_qa_and_sigkill_revocation`, `dsh_acp_busy_permission_non_auto_approval_and_eof_delivery_unknown`, `dsh_spawn_stays_disabled_and_selftest_reports_unverified_without_auth_and_pass_with_fake_auth`) |
| `cargo test --workspace --all-features --locked` | PASS | **153 passed, 0 failed** (incl. 5/5 new `daemon::dsh::{binding,acp}` unit tests + 4/4 `dsh_acp_integration` tests + all `#16`–`#19` desktop suites) |
| `/bin/bash tests/run.sh` | PASS | Full default + `--all-features` Rust suites + 9/9 Bash contract suites |

---

## 5. Zero-Mutation & Cleanup Verification

Verified after all live probes and daemon shutdown:
- `~/.dsh` untouched: `.credentials.yaml` (`Dec 13 00:33`, `626` bytes) unchanged; `~/.dsh/profiles` (`Dec 13 00:36`) contains only `desktop` and `web` (no `acp` profile created).
- `herdr session list --json`: only pre-existing `default` session running; zero `patmat-selftest-*` sessions.
- `hc server status --json`: default `herdr-core` PID `23039` (`version: 0.1.23`, `live: 0`, `finished: 0`) untouched; zero isolated cores lingering.
- Processes & temp directories: zero lingering `patmat-rs`, `dsh --profile`, or `dsh-bridge` processes for this workspace; zero leftover `/private/tmp/pmdsh-*` directories.

---

## 6. User-Authorized Paid Bidirectional Acceptance Runbook (Future Promotion Path)

To promote `herdr` and/or `hc` from `UNVERIFIED (authentication_unavailable)` to `SUPPORTED`, a user with an authorized DeepSeek API key can run (without touching `~/.dsh` or live sessions):

```bash
# 1. Verify herdr 0.9.5 (3 isolated dsh ACP sessions, all 4 Q27 scenarios):
DEEPSEEK_API_KEY="<user-authorized-key>" ./scripts/patmat selftest --host herdr --client dsh --yes --json

# 2. Verify hc 0.1.23 backend (and separately with Herdr.app GUI running if verifying GUI):
DEEPSEEK_API_KEY="<user-authorized-key>" ./scripts/patmat selftest --host hc --client dsh --yes --json
```

Promotion criteria (per Ruling `#83 §8.5` & `#99`):
1. Both `round_trip_initiate` (Direction A: `dsh` invokes `mcp__patmat__ask`, observes reply, re-queries via `get_result`) and `round_trip_receive` (Direction B: `dsh` invokes `mcp__patmat__reply` with original `ask_id`), plus `concurrent_reverse_order` and `stop_waiter_reconnect`, return `status: "pass"` with `pane_input_writes == 0` and `cleanup.errors == []`.
2. Zero replies synthesized from ACP stdout and zero `session/request_permission` auto-approvals.
3. Only after a host passes live bidirectional acceptance may `spawn dsh` and ordinary MCP `spawn.kind.enum` be enabled for that specific host in a follow-up change.
