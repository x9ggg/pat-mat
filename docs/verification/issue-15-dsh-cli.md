# Issue #15 Verification Report — DeepSeek CLI (`dsh 0.2.2-rc.5` Daemon-Held ACP Stdio Adapter)

- **Issue**: `#15` (`[12] DeepSeek CLI 正式接入`)
- **Client**: `dsh` CLI (`0.2.2-rc.5`, `/opt/homebrew/bin/dsh`, ACP agent `deepseek-harness-acp/0.0.1`)
- **Latest Live CLI Revision**: `phase1-integration@8dd8ab221d32f4eacfe95fe54a9ed1f111942ee8` (`patmat 0.1.0`, `build_revision="8dd8ab2"`, locked release binary SHA-256 `ce36070e4193933ea73e6e188117babebe82a81864ede5e8f46982f648d78a63`, `7,955,808` bytes; Batch 4A daemons `d_50e18ced533887623d18b0127c63204b`, `d_8d521ce74590aa3f53a1182cf159e109`, `d_20060aeac9a322860cd09d40b7400841`; Batch 4B daemon `d_ae5a605267d0e7ea345834c302104ddd`, `test_mode=false`; supersedes historical `5ef039c` & `4395b4b` runs preserved below)
- **Historical Prior Candidate Revision**: `phase1-integration@5ef039c1b1155e601645dbb1c02caee23c07b4b7` (SHA-256 `317b9a1166b3b9903013276e434b873e4cdcd491e5d25c643ef5ee98d3ebb553`, daemons `d_2bb7a19be7ca31ad7ebd5f86b7b1e6de` & `d_3991ad4f3423cbb60d0df02ad7a21ab6`)
- **Historical Retained `Herdr.app` GUI Exclusion Check Revision**: `phase1-integration@a6cce2f9fa52b82a70d3ca0c1bddb0bcd7606f0a` (`Herdr.app 0.1.21`, `hc 0.1.23`; `mods/patmat/main.js` unchanged since `a6cce2f`)
- **Authoritative Rulings & Hardening Closures**: Codex Rulings `#83` Part 3 (`dsh --profile acp` Daemon-held stdio adapter), `#99` (strict credential isolation), `#184` (read-only in-memory Cordis FD-3 `CredentialProvider` + ACP Flash model selection + 2-stage S3 HOLD/RELEASE), `#205` (B1–B4 async ACP queue), `#221` (strict 2-stage S4 waiter cancel via `dsh_get_result` `peer_fd` disconnect), pre-merge adjudication **`F3`**, **`F10(a)`**, **`F10(b)`**, **`F15`**, **`F16(a)`**, **`F16(b)`**, and R2 security/reliability hardening **`S2/P5`** (`3cd73fe5`/`615aa5a9`: isolated `dsh` dir `0700` + ancestor symlink checks, 4-state `HcCoreObservation`, dual-layer fail-closed cleanup with zero `kill`/`rm`/`stop` on unverified/replaced core), **`S4`** (`f38850b3`: exact `4096`-cap `known_dsh_instances` + atomic RAII pre-launch reservation preserving `F10(a)`), and **`hc 0.1.23` `hc get` PID backfill** (`afe22a21` + `8dd8ab22`).
- **Desktop Independence**: Completely separate from Issue `#18` (`deepseek-desktop`, `/Applications/DeepSeek Harness.app` `0.3.0-rc.1` / `0.3.0-rc.2`). DeepSeek Desktop results **never** substitute for `#15`.
- **Live Safety Compliance**: Zero modifications to `~/.dsh/*`, `~/.dsh/profiles/*`, or `~/.dsh/.credentials.yaml` (all SHA-256 digests verified identical before & after); zero disk secrets written; zero touches to live `herdr` `default` session/panes or default `herdr-core`; zero pane-input delivery (`pane_input_writes=0`, `forbidden_pane_input_attempts=0`, `acp_deliveries=10` per host on `8dd8ab2`).

---

## 1. Per-Host Capability & Acceptance Matrix (`8dd8ab2` & Historical Retained `a6cce2f`)

| Capability / Verification Item | `herdr 0.9.5` (isolated headless session) | `hc 0.1.23` Backend (`herdr-core`) | `Herdr.app 0.1.21` GUI *(Historical Retained `a6cce2f`)* |
|---|---|---|---|
| ACP `initialize`, `session/new`, ordinary `patmat-rs mcp` mount & live child process (`F3` run auth) | **PASS** (`8dd8ab2` live probe & S1–S4 PASS) | **PASS** (`8dd8ab2` live probe & S1–S4 PASS) | N/A (isolated `dsh` selftest runs on `hc` backend) |
| `#15` Daemon-held host/terminal/wrapper/`dsh`/ACP binding & `who` discovery | **PASS** (`8dd8ab2`) | **PASS** (`8dd8ab2`) | **PASS (honestly excluded, retained `a6cce2f`)** — background `dsh acp` (`t22`, `foreground=node`, `reported=false`) excluded from `patmat who`, native `Agents` sidebar, and `mods/patmat/main.js` (`KNOWN_AGENT_RE`) |
| Real host-boundary zero pane-input delivery audit (`F10(a)` + `S4` 4096-cap RAII) | **PASS** (`8dd8ab2` `st_ff77db56…`: `acp_deliveries=10`, `pane_input_writes=0`, `forbidden_pane_input_attempts=0`) | **PASS** (`8dd8ab2` `st_ff77db56…`: `acp_deliveries=10`, `pane_input_writes=0`, `forbidden_pane_input_attempts=0`) | **ENFORCED** |
| Read-only in-memory Cordis FD-3 existing-auth (zero disk secrets) | **PASS** (`~/.dsh/.credentials.yaml` SHA-256 unchanged; `deepseek-flash` × 3) | **PASS** (`~/.dsh/.credentials.yaml` SHA-256 unchanged; `deepseek-flash` × 3) | N/A |
| Zero-credential probe fail-closed (`F16(b)` structured `block_reason`) | **PASS** (`8dd8ab2` `st_1c6cbf65…`, exit `13`, `block_reason="authentication_required"`, `acp_deliveries=0`, `forbidden_pane_input_attempts=0`) | **PASS** (`8dd8ab2` `st_1c6cbf65…`, exit `13`, `block_reason="authentication_required"`, `acp_deliveries=0`, `forbidden_pane_input_attempts=0`) | N/A |
| Mid-launch failure cleanup (`F10(b)`) & `hc` status-unavailable refusal (`S2/P5`) | Covered by offline `dsh_acp_integration` (`25/25`) | **PASS LIVE** (`8dd8ab2`: `st_8fb209e5…` `created=2, removed=2`; `st_dcb93448…` status-unavailable `0` `kill`/`rm`/`stop`, backfilled PID `35022`, `retained=2`, `workspace_retained` intact) | N/A |
| Live bidirectional Q&A, strict S3 reverse order, strict S4 `dsh_get_result` `0->1->0` & `F15` `turn_ended` | **PASS (`4/4`, exit `0`)** — `8dd8ab2` `st_ff77db56…` (`created=4, removed=4, closed_bindings=3`) | **PASS (`4/4`, exit `0`)** — `8dd8ab2` `st_ff77db56…` (`created=4, removed=4, closed_bindings=3`) | N/A (`KNOWN_AGENT_RE` verified on `a6cce2f`) |
| Plain pane-input text delivery (`herdr agent prompt`/`send-keys`, `hc send`/`keys`) | **PERMANENTLY FORBIDDEN** | **PERMANENTLY FORBIDDEN** | **PERMANENTLY FORBIDDEN** |
| **Production `patmat spawn dsh` & ordinary MCP `spawn.kind.enum` (`F16(a)`)** | **PERMANENTLY DISABLED in Phase 1** (`client_unsupported`, exit `12`) | **PERMANENTLY DISABLED in Phase 1** (`client_unsupported`, exit `12`) | **PERMANENTLY DISABLED in Phase 1** (`client_unsupported`, exit `12`) |

---

## 1A. R2 Stage B Locked Candidate (`8dd8ab2`, `H' = ce36070e…`) Same-Version Live Evidence (`S2/P5`, `S4`, `hc get` PID Backfill)

### 1A.1 Full ACP S1–S4 Live Run (`st_ff77db563e4ba65af02e4e4001a84254`, `8dd8ab2`)
- **Daemon & Binary**: `d_ae5a605267d0e7ea345834c302104ddd` (`PID 54871`), `client_build_revision == daemon_build_revision == "8dd8ab2"`, `binary_sha256 == ce36070e4193933ea73e6e188117babebe82a81864ede5e8f46982f648d78a63`.
- **Verdict**: **PASS (`8/8`, exit `0`)** in `65,756 ms` (`herdr`: `33,261 ms`, nonce `edb0b09f3ea33a05`; `hc`: `32,456 ms`, nonce `cf79d84e92a18b20`).
- **F10(a) Real Host-Boundary Audit**: Both hosts reported `acp_deliveries=10`, `pane_input_writes=0`, `forbidden_pane_input_attempts=0`, `selected_models=["deepseek-account","deepseek-flash"] × 3`.
- **F10(b) Cleanup Accounting**: `created=8, removed=8, retained=[], closed_bindings=6, errors=[]` (`created=4, removed=4, closed_bindings=3` per host).
- **F15 `turn_ended` Evidence**: Live ACP `state_transitions` recorded real `idle -> working -> turn_ended -> idle` transitions on every turn.

| Host | Scenario | Ask ID(s) | Delivery & ACP Evidence | Reply SHA-256 | Duration | Status |
|---|---|---|---|---|---:|---|
| `herdr 0.9.5` | S1 `round_trip_initiate` | `selftest-a-cd4132a12356ed4ffd5f9a59ec5dfe82` | `delivered`, `E1=6`, `E2=7`, `notif=delivered` (`1,409 ms`) | `90a4c7a0…b5cb3e6f` | `5,414 ms` | **PASS** |
| `herdr 0.9.5` | S2 `round_trip_receive` | `selftest-r-183b0e878733d8d0bd21e6e68add0c85` | `delivered`, `E1=7`, `E2=8`, `notif=delivered` (`954 ms`) | `6dcb9448…b01fca06` | `4,956 ms` | **PASS** |
| `herdr 0.9.5` | S3 `concurrent_reverse_order` | A: `selftest-a-cdc5a7d4…`<br>B: `selftest-b-3d462c57…` | `delivered`, `notif=delivered`, `reply_order=["selftest-b","selftest-a"]` | A: `cc7920c5…af8fa4f4`<br>B: `f4d51e69…4d857f3a` | `9,590 ms` | **PASS** |
| `herdr 0.9.5` | S4 `stop_waiter_reconnect` | `selftest-a-1192f5548b97fe7cf4f75d7c65167ecb` | `dsh_get_result` `E1=12`, `0->1->0` (`1797334988606 < 1797334988655 < 1797334989514`) | `c05a7e6d…ca4a8fe0` | `5,283 ms` | **PASS** |
| `hc 0.1.23` | S1 `round_trip_initiate` | `selftest-a-431045bff1e8a93934b6f0ee16db68d8` | `delivered`, `E1=6`, `E2=7`, `notif=delivered` (`1,344 ms`) | `3b8b2f12…b10782b9` | `5,493 ms` | **PASS** |
| `hc 0.1.23` | S2 `round_trip_receive` | `selftest-r-96b615bba7c7f5428305181a6d39b6a8` | `delivered`, `E1=7`, `E2=8`, `notif=delivered` (`1,414 ms`) | `6f45a43d…9e7d4f0e` | `5,499 ms` | **PASS** |
| `hc 0.1.23` | S3 `concurrent_reverse_order` | A: `selftest-a-31ba3b41…`<br>B: `selftest-b-13717985…` | `delivered`, `notif=delivered`, `reply_order=["selftest-b","selftest-a"]` | A: `029a1883…33b0dcca`<br>B: `8a108cc5…11b54859` | `9,970 ms` | **PASS** |
| `hc 0.1.23` | S4 `stop_waiter_reconnect` | `selftest-a-6c54b48bac2525ac2fb839fe21ff116f` | `dsh_get_result` `E1=12`, `0->1->0` (`1797335021332 < 1797335021360 < 1797335022087`) | `37175205…2b32ee98` | `4,770 ms` | **PASS** |

### 1A.2 Zero-Auth Probe (`st_1c6cbf65…`), Mid-Launch Failure Cleanup (`st_8fb209e5…`), & `hc` Status-Unavailable Refusal (`st_dcb93448…`) on `8dd8ab2`
- **Zero-Auth Probe (`st_1c6cbf65a671f4100f39f188dab32845`, `d_50e18ced…`) — PASS (exit `13`, `4,638 ms`, `0` spend)**:
  - Top-level `status="unverified"`, `block_reason="authentication_required"`; per host `reason_code="authentication_unavailable"`, `block_reason="authentication_required"`.
  - `acp_binding_and_mcp_probe` PASS on both `herdr` (`2,498 ms`, nonce `bccd87d08d50bdd6`, `acp_session_id=f0706eea-d8de-4d4c-bb0f-02eb7fddbc81`, `wrapper_pid=33958`, `dsh_pid=33959`) and `hc` (`2,096 ms`, nonce `9de0e9941b94a369`, `acp_session_id=2394f003-bd82-4fc4-a556-0885dda80b86`, `wrapper_pid=34035`, `dsh_pid=34038`) with `mcp_mounted=true`, `mcp_child_verified=true`, `post_exit_excluded=true`, `acp_deliveries=0`, `pane_input_writes=0`, `forbidden_pane_input_attempts=0`; cleanup `created=4, removed=4, retained=[], closed_bindings=0, errors=[]`.
- **Isolated `hc` Mid-Launch Failure Cleanup (`st_8fb209e51128a62e04dc64a4aa5baea7`, `d_8d521ce7…`) — PASS (exit `13`, `976 ms`, nonce `9fdbfc35fd086858`, `0` spend)**:
  - `reason_code="stale_instance"` (`"ACP transport closed during initialize: EOF on ACP stream"`); cleanup **`created=2, removed=2, retained=[], closed_bindings=0, errors=[]`**, `workspace_retained=null`.
- **`S2/P5` Isolated `hc` Status-Unavailable Fail-Closed Refusal + Live `hc get` PID Backfill (`st_dcb934487e4239505771d78b8598d1f6`, `d_20060aea…`) — PASS (exit `13`, `3,121 ms`, nonce `b51bd6915a36a4de`, `0` spend)**:
  - **Live `8dd8ab2` PID backfill proof**: `resources.json` persisted `process_pid=35022, process_start_us=1797333764242278`, matching live `hc get --json t1` (`pid=35022`).
  - **Zero destructive commands under status outage**: Wrapper intercepted `9` `hc server status --json` cleanup probes (`exit=1`) across `18` total invocations with **ZERO `hc kill`, ZERO `hc rm`, and ZERO `hc server stop`**.
  - **Accounting & preservation**: `created=2, removed=0, retained=["hc:hc_terminal:t1","hc:hc_core:patmat-selftest-dcb93448"]` (`created == removed + retained.len()`), `closed_bindings=0`, `retained_bindings=["hc:dsh_binding:t1"]`, `workspace_retained="/private/tmp/patmat-selftest-dcb93448-eafbfb-hc-dsh"` + `resources.json` preserved; `run_end` closed ACP binding cleanly (`t1` exited `0`, `signal=null`) without `hc kill`, followed by clean manual stop of the isolated core (`{"stopped":true}`) and workspace removal.
- **Dotfile Integrity (`8dd8ab2`)**: `~/.dsh/.credentials.yaml` (`7f3ce883…`) and `~/.dsh/profiles/{desktop,web}/cordis.patch.yml` (`0e56f8ac…`, `29d79784…`) verified byte-for-byte identical across all 11/11 monitored dotfiles.

---

## 1B. Historical Prior Candidate (`5ef039c`) Same-Version Live Evidence (Superseded by `8dd8ab2` Above)

> **Important Historical Audit Note (`F10(a)`)**: On earlier revision `4395b4b` (preserved in Sections 2–3 below), `pane_input_writes=0` did not yet have a production host-boundary increment/rejection hook and could not independently prove zero writes at runtime. In `5ef039c`, `F10(a)` added unified host-boundary auditing (`forbidden_pane_input_attempts` + `pane_input_writes` + `acp_deliveries` scoped per `run_id`) and `F10(b)` separated `closed_bindings` from host `created`/`removed`/`retained`; in `8dd8ab2`, `S2/P5` and `S4` further hardened dual-layer fail-closed cleanup and `4096`-cap historical identity tracking (`dsh_acp_integration` `25/25`).

### 1B.1 Full ACP S1–S4 Live Run (`st_070dfddd37ba8f049f88395d64532844`, `5ef039c`)
- **Daemon & Binary**: `d_2bb7a19be7ca31ad7ebd5f86b7b1e6de`, `client_build_revision == daemon_build_revision == "5ef039c"`, `binary_sha256 == 317b9a1166b3b9903013276e434b873e4cdcd491e5d25c643ef5ee98d3ebb553`.
- **Verdict**: **PASS (`8/8`, exit `0`)** in `61,137 ms` (`herdr`: `28,860 ms`, nonce `a36a2aa81a3e77e1`; `hc`: `32,220 ms`, nonce `f546de0e4cc8fc38`).
- **F10(a) Real Host-Boundary Audit**: Both hosts reported `acp_deliveries=10`, `pane_input_writes=0`, `forbidden_pane_input_attempts=0`, `selected_models=["deepseek-account","deepseek-flash"] × 3`.
- **F10(b) Cleanup Accounting**: `created=8, removed=8, retained=[], closed_bindings=6, errors=[]` (`created=4, removed=4, closed_bindings=3` per host).
- **F15 `turn_ended` Evidence**: Live ACP `state_transitions` recorded real `idle -> working -> turn_ended -> idle` transitions on every turn.

| Host | Scenario | Ask ID(s) | Delivery & ACP Evidence | Reply SHA-256 | Duration | Status |
|---|---|---|---|---|---:|---|
| `herdr 0.9.5` | S1 `round_trip_initiate` | `selftest-a-a9e4310776099875c02691a15e9ec7c5` | `delivered`, `E1=6`, `E2=7`, `notif=delivered` (`1,227 ms`) | `2ddac463…1a152bc` | `4,844 ms` | **PASS** |
| `herdr 0.9.5` | S2 `round_trip_receive` | `selftest-r-c6666f9e04e793178d1a7da795704600` | `delivered`, `E1=7`, `E2=8`, `notif=delivered` (`1,171 ms`) | `59329d1a…a87a11e` | `4,924 ms` | **PASS** |
| `herdr 0.9.5` | S3 `concurrent_reverse_order` | A: `selftest-a-8df54245…`<br>B: `selftest-b-db4beb5f…` | `delivered`, `notif=delivered`, `reply_order=["selftest-b","selftest-a"]` | A: `f47c493c…be03e51`<br>B: `90d2d159…21a51f70` | `8,208 ms` | **PASS** |
| `herdr 0.9.5` | S4 `stop_waiter_reconnect` | `selftest-a-66a7c969640c63694be52eb2dec41746` | `dsh_get_result` `0->1->0` (`1797243197073 < 1797243197094 < 1797243197703`) | `9f9a5faa…87f09db1` | `4,291 ms` | **PASS** |
| `hc 0.1.23` | S1 `round_trip_initiate` | `selftest-a-87c59ad22905b1904de2d4f8b6d32733` | `delivered`, `E1=6`, `E2=7`, `notif=delivered` (`1,474 ms`) | `661d9f94…dfeac72b` | `5,861 ms` | **PASS** |
| `hc 0.1.23` | S2 `round_trip_receive` | `selftest-r-7cf1b42e57fec006cea870b48849dd0c` | `delivered`, `E1=7`, `E2=8`, `notif=delivered` (`1,348 ms`) | `5acacadc…afa48f6e` | `4,978 ms` | **PASS** |
| `hc 0.1.23` | S3 `concurrent_reverse_order` | A: `selftest-a-e0d94a16…`<br>B: `selftest-b-e3d89633…` | `delivered`, `notif=delivered`, `reply_order=["selftest-b","selftest-a"]` | A: `8b1b02a2…fd4c3e5`<br>B: `22d17c05…21b664c` | `9,469 ms` | **PASS** |
| `hc 0.1.23` | S4 `stop_waiter_reconnect` | `selftest-a-b49423e3e8145b373f682a41734a6b32` | `dsh_get_result` `0->1->0` (`1797243228596 < 1797243228612 < 1797243229567`) | `7d3e9d98…1de9fd7` | `4,903 ms` | **PASS** |

### 1B.2 Zero-Auth Probe (`st_0bd15a73…`) & Isolated `hc` Mid-Launch Failure Cleanup (`st_db506a2b…`) on `5ef039c`
- **Zero-Auth Probe (`st_0bd15a73e566eef0640d83a5ff0c8d8c`, `d_2bb7a19b…`) — PASS (exit `13`, `4,984 ms`)**:
  - Top-level `status="unverified"`, **`block_reason="authentication_required"`** (`F16(b)`); each host entry in `combinations[*]` reports `status="unverified"`, `reason_code="authentication_unavailable"`, **`block_reason="authentication_required"`**.
  - `acp_binding_and_mcp_probe` PASS on both `herdr` (`2,377 ms`, `acp_session_id=506ab54b…`) and `hc` (`1,748 ms`, `acp_session_id=f6742971…`) with `mcp_mounted=true`, `mcp_child_verified=true`, `post_exit_excluded=true`, `acp_deliveries=0`, `pane_input_writes=0`, `forbidden_pane_input_attempts=0`; cleanup `created=4, removed=4, retained=[], closed_bindings=0, errors=[]`.
- **Isolated `hc` Mid-Launch Failure Cleanup (`st_db506a2bdfd7feadbbfbafd4bec0e429`, `d_3991ad4f…`) — PASS (exit `13`, `1,271 ms`, zero spend)**:
  - Shim traced `[--version, --profile acp]` and exited `42` during ACP `initialize` (`reason_code="stale_instance"`, `"ACP transport closed during initialize: EOF on ACP stream"`).
  - Cleanup proved **`created=2, removed=2, retained=[], closed_bindings=0, errors=[]`**; `hc` processes, `/tmp` selftest paths, and default `hc ls` (`terminals: []`) were strictly identical before and after.
- **Dotfile Integrity (`5ef039c`)**: `~/.dsh/.credentials.yaml` (`7f3ce883…`) and `~/.dsh/profiles/{desktop,web}/cordis.patch.yml` (`0e56f8ac…`, `29d79784…`) verified byte-for-byte identical across all 11/11 dotfiles.

---

## 2. Historical Phase B v3 Live Existing-Auth Evidence (`st_c3fe72a2`, `4395b4b`, Superseded by `5ef039c` Above)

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

## 3. Historical Zero-Credential Probe (`st_de840e71`, `4395b4b`, Superseded by `st_0bd15a73` on `5ef039c`)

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

## 4. Historical Retained `Herdr.app 0.1.21` GUI `KNOWN_AGENT_RE` Non-Misclassification Evidence (`a6cce2f`)

During live `Herdr.app 0.1.21` GUI verification (space `pm-gui-verify`, `sp63d67b94fd5083675b2a918143d7336d`), `dsh acp` was launched via `hc run --bg` (`t22`, isolated `HOME`/`DSH_HOME`) with `patmat.name=gui-dsh-probe`, `patmat.short=DSH探针`, `patmat.role=非误判验证`:
- `hc get t22 --json` confirmed `reported: false`, `status: null`, `foreground.name: "node"`.
- Both `patmat who --json`, native `Agents` sidebar, and candidate `mods/patmat/main.js` (`KNOWN_AGENT_RE` explicitly excludes `dsh`/`node`, fixing legacy `main.js`'s `!isShell("node")` false positive) cleanly **excluded** `t22` with zero false card (visually confirmed in `herdr-app shot` while `JS Node` tab was live).

---

## 5. Architecture, Hard Constraints & Permanent Phase 1 Boundaries

Dedicated module ownership under `crates/patmat/src/daemon/dsh/` (`auth.rs`, `binding.rs`, `acp.rs`, `lifecycle.rs`, `mod.rs`):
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
