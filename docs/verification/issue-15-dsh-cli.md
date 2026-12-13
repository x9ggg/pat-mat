# Issue #15 Verification Report — DeepSeek CLI (`dsh 0.2.2-rc.5` Daemon-Held ACP Stdio Adapter)

- **Issue**: `#15` (`[12] DeepSeek CLI 正式接入`)
- **Client**: `dsh` CLI (`0.2.2-rc.5`, `/opt/homebrew/bin/dsh`, ACP agent `deepseek-harness-acp/0.0.1`)
- **Latest Live CLI Revision**: `phase1-integration@4395b4b7ff500b088b6d81e99ebe196c76e1690e` (`patmat 0.1.0`, `build_revision="4395b4b"`, release binary SHA-256 `f3c6c531cea688ee855fc476b898abab806e24346ba30923e8e4c49fa81596c4`, resident daemon `d_e2adecf3299b74207a442d658c933e02`, PID `75361`, `test_mode=false`)
- **Latest `Herdr.app` GUI Exclusion Check Revision**: `phase1-integration@a6cce2f9fa52b82a70d3ca0c1bddb0bcd7606f0a` (`Herdr.app 0.1.21`, `hc 0.1.23`)
- **Authoritative Rulings**: Codex Rulings `#83` Part 3 (`dsh --profile acp` Daemon-held stdio adapter), `#99` (strict credential isolation), `#184` (read-only in-memory Cordis FD-3 `CredentialProvider` + ACP Flash model selection + 2-stage S3 HOLD/RELEASE), `#205` (B1–B4 async ACP queue), and `#221` (strict 2-stage S4 waiter cancel via `dsh_get_result` `peer_fd` disconnect).
- **Desktop Independence**: Completely separate from Issue `#18` (`deepseek-desktop`, `/Applications/DeepSeek Harness.app` `0.3.0-rc.1`). DeepSeek Desktop results **never** substitute for `#15`.
- **Live Safety Compliance**: Zero modifications to `~/.dsh/*`, `~/.dsh/profiles/*`, or `~/.dsh/.credentials.yaml` (all SHA-256 digests verified identical before & after); zero disk secrets written; zero touches to live `herdr` `default` session/panes or default `herdr-core` (PID `23039`); zero pane-input delivery (`pane_input_writes=0`, SQLite `"pane_input_used":false` on 10/10 asks).

---

## 1. Per-Host Capability & Acceptance Matrix (`4395b4b` & `a6cce2f`)

| Capability / Verification Item | `herdr 0.9.5` (isolated headless session) | `hc 0.1.23` Backend (`herdr-core`) | `Herdr.app 0.1.21` GUI |
|---|---|---|---|
| ACP `initialize`, `session/new`, ordinary `patmat-rs mcp` mount & live child process | **PASS** (live probe & live S1–S4 PASS) | **PASS** (live probe & live S1–S4 PASS) | N/A (isolated `dsh` selftest runs on `hc` backend) |
| `#15` Daemon-held host/terminal/wrapper/`dsh`/ACP binding & `who` discovery | **PASS** | **PASS** | **PASS (honestly excluded)** — background `dsh acp` (`t22`, `foreground=node`, `reported=false`) excluded from `patmat who`, native `Agents` sidebar, and `mods/patmat/main.js` (`KNOWN_AGENT_RE`) with zero false card |
| Zero pane-input delivery invariant (`pane_input_writes=0`) | **PASS** (`10` ACP deliveries, `0` pane writes; SQLite `pane_input_used=false` 5/5) | **PASS** (`10` ACP deliveries on `hc`, `0` pane writes; SQLite `pane_input_used=false` 5/5) | **ENFORCED** |
| Read-only in-memory Cordis FD-3 existing-auth (zero disk secrets) | **PASS** (`~/.dsh/.credentials.yaml` SHA-256 unchanged; `selected_models=["deepseek-account","deepseek-flash"] × 3`) | **PASS** (`~/.dsh/.credentials.yaml` SHA-256 unchanged; `selected_models=["deepseek-account","deepseek-flash"] × 3`) | N/A |
| Zero-credential probe fail-closed (`env -u DEEPSEEK_API_KEY`, no `--allow-existing-auth`) | **PASS** (`st_de840e71`, exit `13`, `authentication_unavailable`, `acp_deliveries=0`) | **PASS** (`st_de840e71`, exit `13`, `authentication_unavailable`, `acp_deliveries=0`) | N/A |
| Live bidirectional Q&A, strict 2-stage S3 reverse order & strict 2-stage S4 `dsh_get_result` `0->1->0` | **PASS (`4/4`, exit `0`)** — `st_c3fe72a2` | **PASS (`4/4`, exit `0`)** — `st_c3fe72a2` | N/A (GUI `KNOWN_AGENT_RE` non-misclassification verified on `a6cce2f`) |
| Plain pane-input text delivery (`herdr agent prompt`/`send-keys`, `hc send`/`keys`) | **PERMANENTLY FORBIDDEN** | **PERMANENTLY FORBIDDEN** | **PERMANENTLY FORBIDDEN** |
| **Production `patmat spawn dsh` & ordinary MCP `spawn.kind.enum`** | **PERMANENTLY DISABLED in Phase 1** (`client_unsupported`, exit `12`) | **PERMANENTLY DISABLED in Phase 1** (`client_unsupported`, exit `12`) | **PERMANENTLY DISABLED in Phase 1** (`client_unsupported`, exit `12`) |

---

## 2. Live Existing-Auth Full S1–S4 Acceptance Evidence (`st_c3fe72a2`, `4395b4b`)

- **Command**:
  ```bash
  env -u DEEPSEEK_API_KEY ./scripts/patmat selftest --host all --client dsh --yes --allow-existing-auth --timeout 180 --json
  ```
- **Run ID**: `st_c3fe72a2f3efc670bb86130ebf2c4efc` · **Exit Code**: **`0`** · **Status**: **`pass`** (**`8 / 8`** scenarios passed across both hosts) · **Duration**: `62,506 ms` (`herdr`: `30,933 ms`, nonce `2d9235842c8efb9e`; `hc`: `31,548 ms`, nonce `5ffaac3b2dfdca4f`)
- **Persisted redacted report**: `~/.local/state/patmat/selftest/st_c3fe72a2f3efc670bb86130ebf2c4efc/report.json` (`0600`)
- **Isolation & Auth**: `isolated_workdir_with_existing_auth` — isolated temp `HOME`, `DSH_HOME`, and ephemeral ACP profile; read-only in-memory Cordis FD-3 `CredentialProvider` exposed only the `deepseek-account-platform` grant in memory without writing any secret to disk or touching `~/.dsh/.credentials.yaml`.
- **Selected Models (all 6 sessions)**: `["deepseek-account","deepseek-flash"]` × 3 on `herdr`; `["deepseek-account","deepseek-flash"]` × 3 on `hc`.
- **Zero Pane-Input & Full ACP Delivery Proof (JSON + Read-Only SQLite)**:
  - `herdr`: `acp_deliveries=10`, `pane_input_writes=0`.
  - `hc`: `acp_deliveries=20` (cumulative across the combined run; `10` on `hc`), `pane_input_writes=0`.
  - Read-only SQLite `deliveries`: **10 / 10** asks (`5` on `herdr`, `5` on `hc`) recorded `"channel":"dsh_acp"`, `"state":"delivered"`, and **`"pane_input_used":false`**.
  - Read-only SQLite `notifications`: **10 / 10** reply notifications recorded `state="delivered"`, `error_code=NULL`.
- **Cleanup**: `created=8, removed=8, retained=0, errors=0` (`4/4` per host).

### 2.1 Per-Host Scenario Breakdown (`dsh 0.2.2-rc.5`)

| Host (Nonce, Duration) | Scenario | Ask ID(s) | Target | Delivery & Notification Evidence (JSON + SQLite) | ACP Event-1 / Event-2 | Reply SHA-256 | Duration | Status |
|---|---|---|---|---|---|---|---:|---|
| `herdr 0.9.5`<br>`2d9235842c8efb9e`<br>`30,933 ms` | S1 `round_trip_initiate` | `selftest-a-3bc1621d4001575c581f51fbe1384aaa` | `selftest-r@w1:p3` | `dsh_acp`, `delivered`, `pane_input_used=false`, `acp_prompt_id=4`, `dsh_pid=76577`. `created=1797181064372` -> `saved=1797181065595` (`+1,223 ms`). `notif=delivered` (`1,192 ms`). | `E1=6`, `E2=7` | `1111c6ea82fade70d34c7e5473858c3d6e7d56b01e98f94127b0b42e61a7795a` | `5,524 ms` | **PASS** |
| `herdr 0.9.5` | S2 `round_trip_receive` | `selftest-r-4972ef565efd972ea2d4188ed17ec18e` | `selftest-a@w1:p1` | `dsh_acp`, `delivered`, `pane_input_used=false`, `acp_prompt_id=8`, `dsh_pid=76377`. `created=1797181070241` -> `saved=1797181071251` (`+1,010 ms`). `notif=delivered` (`1,432 ms`). | `E1=7`, `E2=8` | `1521c62d748797555cc3d98b6c4d423fa4a4578c17f14bea918c951ffaaced7f` | `5,858 ms` | **PASS** |
| `herdr 0.9.5` | S3 `concurrent_reverse_order` | A: `selftest-a-e3543ff1bc61e4f783f9b3d03df0d8af`<br>B: `selftest-b-e2a6654e15e59b7a30677bccd4ccd30c` | `selftest-r@w1:p3` | Both `dsh_acp`, `delivered`, `pane_input_used=false` (`acp_prompt_id=9,10`); both `notif=delivered`; `reply_order=["selftest-b","selftest-a"]` (zero cross-wire). | `notif=delivered` | A: `ac772dfe385e58e377cd607e20e2cb72d577342a348c26f244dee836636f9c1b`<br>B: `4ad0d528022e0febfb0456033ef09f1b9d8569dabfd23e2239a6ba0dc1613021` | `9,047 ms` | **PASS** |
| `herdr 0.9.5` | S4 `stop_waiter_reconnect` | `selftest-a-9985d19be92bc71446f2ce217bb657df` | `selftest-r@w1:p3` | `dsh_acp`, `delivered`, `pane_input_used=false`, `acp_prompt_id=12`. `created=1797181085249` -> `saved=1797181087934`. `notif=delivered`. | `E1=12`, `E2=null`* | `ed31b8326be00cd68501ca1011bd14f72d7211136158228ec1b0bbb0fc8311af` | `4,762 ms` | **PASS** |
| `hc 0.1.23`<br>`5ffaac3b2dfdca4f`<br>`31,548 ms` | S1 `round_trip_initiate` | `selftest-a-366f430a9bb734c877cfc344e9ed8bf2` | `selftest-r@t3` | `dsh_acp`, `delivered`, `pane_input_used=false`, `acp_prompt_id=4`, `dsh_pid=77190`. `created=1797181095524` -> `saved=1797181096684` (`+1,160 ms`). `notif=delivered` (`1,470 ms`). | `E1=6`, `E2=7` | `18c4c2b30efb78701a8908a2a2c419bcc6a02837a439486066983a7dbeec8235` | `6,061 ms` | **PASS** |
| `hc 0.1.23` | S2 `round_trip_receive` | `selftest-r-ba0519a6572ef4ff5f7081f7bac88400` | `selftest-a@t1` | `dsh_acp`, `delivered`, `pane_input_used=false`, `acp_prompt_id=8`, `dsh_pid=77167`. `created=1797181101376` -> `saved=1797181102613` (`+1,237 ms`). `notif=delivered` (`1,333 ms`). | `E1=7`, `E2=8` | `8d735dd05df9c0fb98095d3dc7234f5cfb07448212f421a0fe958d73726be648` | `5,285 ms` | **PASS** |
| `hc 0.1.23` | S3 `concurrent_reverse_order` | A: `selftest-a-806052fdec8c1e80fc1b5a09a4d70537`<br>B: `selftest-b-1b2ba5e06cadd80d780ddc03dcdedd91` | `selftest-r@t3` | Both `dsh_acp`, `delivered`, `pane_input_used=false` (`acp_prompt_id=9,10`); both `notif=delivered`; `reply_order=["selftest-b","selftest-a"]` (zero cross-wire). | `notif=delivered` | A: `153746f0bd177a94154445f496bf9d1e01c22e42ca262d2edd8e55c87f4a8b98`<br>B: `5c0198d45a77cfd3e48622391a1b8b44ebf077aacdfc207609964f3758fbebb9` | `9,147 ms` | **PASS** |
| `hc 0.1.23` | S4 `stop_waiter_reconnect` | `selftest-a-04e5b81d023f9e71c9a2ba81dfe58ad6` | `selftest-r@t3` | `dsh_acp`, `delivered`, `pane_input_used=false`, `acp_prompt_id=12`. `created=1797181116779` -> `saved=1797181119305`. `notif=delivered`. | `E1=12`, `E2=null`* | `c5b1cdf198f792cc3f9b8b8969f5abb9dc54b18c607fee7b50fc1cf66bca21fb` | `5,031 ms` | **PASS** |

*\*In S4, Event 1 (`E1=12`) delivers the reply-ready ACP notification to the requester while reconnect verification intentionally uses a fresh daemon IPC connection + zero-wait cross-check (`daemon_ipc_crosscheck`), so `event2_prompt_id` is omitted by design.*

### 2.2 Strict 2-Stage S3 Reverse-Order & S4 `dsh_get_result` `0->1->0` Evidence

- **S3 strict reverse-order timestamps (read-only SQLite)**:
  - `dsh × herdr`: `A.created_at (1797181076085) < B.created_at (1797181078717, +2,632 ms) < B.reply.saved_at (1797181080320, +1,603 ms) < A.reply.saved_at (1797181081640, +1,320 ms)` — **STRICTLY SATISFIED**, zero cross-wire (`w1:p1` vs `w1:p2`).
  - `dsh × hc`: `A.created_at (1797181107120) < B.created_at (1797181109513, +2,393 ms) < B.reply.saved_at (1797181111429, +1,916 ms) < A.reply.saved_at (1797181113232, +1,803 ms)` — **STRICTLY SATISFIED**, zero cross-wire (`t1` vs `t2`).
- **S4 strict 2-stage HOLD -> Arm (`0 -> 1`) -> Cancel (`1 -> 0`) via `dsh_get_result` `peer_fd` disconnect -> RELEASE (`s4_evidence`)**:

| Field | `dsh × herdr` (`selftest-a-9985d19b…`) | `dsh × hc` (`selftest-a-04e5b81d…`) |
|---|---|---|
| `hold_receipt_observed` / `hold_pending_verified` | `true` / `true` | `true` / `true` |
| `waiter_observation_mode` | `dsh_get_result` | `dsh_get_result` |
| `ask_waiter_count` (`before -> armed -> after_cancel`) | `0 -> 1 -> 0` | `0 -> 1 -> 0` |
| `global_waiters` (`before -> armed -> after_cancel`) | `0 -> 1 -> 0` | `0 -> 1 -> 0` |
| `waiter_armed_at_ms` / `cancel_requested_at_ms` | `1797181087206` / `1797181087206` | `1797181118133` / `1797181118133` |
| `waiter_cancelled_at_ms` | `1797181087271` (`+65 ms`) | `1797181118189` (`+56 ms`) |
| `release_sent_at_ms` | `1797181087294` (`+23 ms` after cancel) | `1797181118207` (`+18 ms` after cancel) |
| `reply_saved_at_ms` | `1797181087934` (`+640 ms` after release) | `1797181119305` (`+1,098 ms` after release) |
| Strict ordering (`cancelled < release < saved`) | **`1797181087271 < 1797181087294 < 1797181087934` (PASS)** | **`1797181118189 < 1797181118207 < 1797181119305` (PASS)** |
| `client_cancelled` / `daemon_released` / `pending_after_cancel` / `release_submitted` | `true` / `true` / `true` / `true` | `true` / `true` / `true` / `true` |
| `reconnect_sha256_match` / `cross_check_sha256_match` | `true` / `true` | `true` / `true` |
| `daemon_id_before == daemon_id_after` | `d_e2adecf3299b74207a442d658c933e02` (match) | `d_e2adecf3299b74207a442d658c933e02` (match) |

---

## 3. Zero-Credential Fail-Closed Probe (`st_de840e71`, `4395b4b`)

Executed with `env -u DEEPSEEK_API_KEY` and **without** `--allow-existing-auth` (zero paid API calls, zero touches to `~/.dsh/.credentials.yaml`):

```bash
env -u DEEPSEEK_API_KEY ./scripts/patmat selftest --host all --client dsh --yes --json
```

- **Run ID**: `st_de840e71ca083d3f6aa7ad1cfb22b830` · **Exit Code**: **`13`** (expected `unverified` / `authentication_unavailable`) · **Duration**: `4,595 ms` · **Cleanup**: `4/4` removed (`2/2` per host), `0` retained, `0` errors.

| Host | Nonce | Isolation | ACP Probe Details | Duration | Status |
|---|---|---|---|---:|---|
| `herdr 0.9.5` | `8e833c172f4f3366` | `temporary_home` | `acp_session_id=316e18b1-e915-4f20-b57c-928dbd23b4a2`, `agent=deepseek-harness-acp/0.0.1`, `pane=w1:p1`, `wrapper_pid=75873`, `dsh_pid=75874`, `mcp_mounted=true`, `mcp_child_verified=true`, `model_options=2`, `post_exit_excluded=true`, `acp_deliveries=0`, `pane_input_writes=0` | `2,567 ms` (probe `2,085 ms`) | Probe **PASS**; S1/S2 `unverified` (`authentication_unavailable`) |
| `hc 0.1.23` | `17bd370cbeb4f108` | `temporary_home` | `acp_session_id=c87a69e9-32a4-420d-9158-3df2608dc0a8`, `agent=deepseek-harness-acp/0.0.1`, `pane=t1`, `wrapper_pid=76032`, `dsh_pid=76033`, `mcp_mounted=true`, `mcp_child_verified=true`, `model_options=2`, `post_exit_excluded=true`, `acp_deliveries=0`, `pane_input_writes=0` | `2,002 ms` (probe `1,753 ms`) | Probe **PASS**; S1/S2 `unverified` (`authentication_unavailable`) |

---

## 4. `Herdr.app 0.1.21` GUI `KNOWN_AGENT_RE` Non-Misclassification Evidence (`a6cce2f`)

During live `Herdr.app 0.1.21` GUI verification (space `pm-gui-verify`, `sp63d67b94fd5083675b2a918143d7336d`), `dsh acp` was launched via `hc run --bg` (`t22`, isolated `HOME`/`DSH_HOME`) with `patmat.name=gui-dsh-probe`, `patmat.short=DSH探针`, `patmat.role=非误判验证`:
- `hc get t22 --json` confirmed `reported: false`, `status: null`, `foreground.name: "node"`.
- Both `patmat who --json`, native `Agents` sidebar, and candidate `mods/patmat/main.js` (`KNOWN_AGENT_RE` explicitly excludes `dsh`/`node`, fixing legacy `main.js`'s `!isShell("node")` false positive) cleanly **excluded** `t22` with zero false card (visually confirmed in `herdr-app shot` while `JS Node` tab was live).

---

## 5. Architecture, Hard Constraints & Permanent Phase 1 Boundaries

Dedicated module ownership under `crates/patmat/src/daemon/dsh/` (`binding.rs`, `acp.rs`, `lifecycle.rs`, `mod.rs`):
- **Unconditional kernel caller provenance (`MF-01`)**: `verify_caller_provenance` unconditionally enforces `LOCAL_PEERPID` descendant ancestry under `binding.dsh_pid` for all `client_kind`, and rejects IPC-supplied `patmat_bin` / `dsh_bin_override` outside `test_mode`.
- **ACP-only delivery (`deliver_or_host`)**: Permanently forbids pane-input fallback on all `dsh` targets; never holds SQLite transactions across ACP calls; shares `DaemonState`'s 16-subprocess limiter (`MF-17`); never auto-approves `session/request_permission`.
- **Async ACP delivery queue (`32c5fb8`, Rulings `#205` B1–B4)**: Eliminates `acp_session_busy` races on reply notifications and enforces correlated `session/update` turn-progress verification (`MF-17`).
- **Permanent Phase 1 `spawn dsh` boundary**: `patmat spawn dsh` and ordinary MCP `spawn.kind.enum` remain **disabled** (`client_unsupported`, exit `12`) in Phase 1; `doctor` honestly reports `dsh 0.2.2-rc.5` as `unsupported` for ordinary spawn while noting the Daemon-held ACP selftest adapter.

---

## 6. Dotfile Immutability & Cleanup Proof (`4395b4b`)

All monitored DeepSeek dotfiles remained byte-for-byte identical before and after both `st_de840e71` and `st_c3fe72a2`:

| Path | SHA-256 (Before & After) | Match |
|---|---|---|
| `~/.dsh/.credentials.yaml` | `7f3ce8837fe6a2053f15b64c33ac1de5ec82a59467e434b3e1b4208a3ba637f7` | **IDENTICAL** |
| `~/.dsh/profiles/desktop/cordis.patch.yml` | `0e56f8ac9f2543ffe7865607dbed258e3ac8f043c22eb2294ec694e997df05fb` | **IDENTICAL** |
| `~/.dsh/profiles/desktop/cordis.yml` | `c300dcf2ebc5f02062d6591268d29d3db6fe45e0cb138f5467276fe2ba06076e` | **IDENTICAL** |
| `~/.dsh/profiles/desktop/package.json` | `be6372093d0b3cd5dbeb1d6c9dd2c8cb2d2209f3ccfa5e32ecc6c38b8aa2ec7c` | **IDENTICAL** |
| `~/.dsh/profiles/desktop/pnpm-workspace.yaml` | `ae7c5b68e2f157528e62885804e69e88583897b775e03c86fcbe52feaf498aba` | **IDENTICAL** |
| `~/.dsh/profiles/web/cordis.patch.yml` | `29d79784b8ee48edcd5ca0f4b99930892d2685f45e611cc7b4afde7078ad5cde` | **IDENTICAL** |
| `~/.dsh/profiles/web/cordis.yml` | `c300dcf2ebc5f02062d6591268d29d3db6fe45e0cb138f5467276fe2ba06076e` | **IDENTICAL** |
| `~/.dsh/profiles/web/package.json` | `210068ddb9ebc4cdf395ebb53020be6ccaaedb917e74dae16296d62394626398` | **IDENTICAL** |
| `~/.dsh/profiles/web/pnpm-workspace.yaml` | `ae7c5b68e2f157528e62885804e69e88583897b775e03c86fcbe52feaf498aba` | **IDENTICAL** |

- `herdr session list --json`: only `default (running)`.
- Default `herdr-core` PID `23039`: untouched (`live: 0`, `finished: 0`).
- Zero stray CLI `dsh` / `dsh-bridge` / `selftest` processes; `0` new `/private/tmp/pm*` directories leaked.
