# Issue #13 · Codex CLI (`codex 0.177.3`) Real Selftest Verification Report

> **Scope**: Implement `patmat selftest` (rulings Q20, Q25, Q27; rulings `#82`, `#147`, `#184`, `#205`, `#221`) and execute real Codex CLI (`codex-cli 0.177.3`) bidirectional, concurrent, and waiter-cancellation/reconnect verification on both `herdr 0.9.5` and `hc 0.1.23` (`herdr-core` backend), plus live `Herdr.app 0.1.21` GUI surface verification using isolated spaces/sessions and zero user-dotfile mutations.
> **Latest Live CLI, `spawn`/`dismiss` & `Herdr.app` Smoke Revision**: `phase1-integration@8dd8ab221d32f4eacfe95fe54a9ed1f111942ee8` (`patmat 0.1.0`, `build_revision="8dd8ab2"`, locked release binary SHA-256 `ce36070e4193933ea73e6e188117babebe82a81864ede5e8f46982f648d78a63`, `7,955,808` bytes; Batch 4B selftest daemon `d_ae5a605267d0e7ea345834c302104ddd`; Batch 4A `spawn`/`dismiss` daemons `d_cd6d897155ebbbd43e1c95da3379e5ea` / `d_6508168c017fa4ced75863e09f18ce0b` & `Herdr.app 0.1.21` smoke daemon `d_8e4e38cb895be12f41d82264083c75cb`, `test_mode=false`; supersedes prior `5ef039c` baseline preserved below)
> **Historical Prior Candidate Revision**: `phase1-integration@5ef039c1b1155e601645dbb1c02caee23c07b4b7` (SHA-256 `317b9a1166b3b9903013276e434b873e4cdcd491e5d25c643ef5ee98d3ebb553`, selftest daemon `d_2bb7a19be7ca31ad7ebd5f86b7b1e6de`, resident daemon `d_50f0945c27c0b05eb76b04b8a430b01c`)
> **Historical Retained `Herdr.app` Full Overlay Revision**: `phase1-integration@a6cce2f9fa52b82a70d3ca0c1bddb0bcd7606f0a` (`Herdr.app 0.1.21`, `hc 0.1.23`, candidate binary SHA-256 `df8947b019f77b4b246f35a22845288e1c7bb3b7a6d8dc1bfb4c5b2d334facd3`; `mods/patmat/main.js` unchanged since `a6cce2f`; supplemented by `8dd8ab2` native smoke test below)
> **Date**: `2026-12-15` (UTC, R2 Stage B locked candidate `8dd8ab2` live CLI + dual-host `spawn`/`dismiss` + `Herdr.app 0.1.21` native smoke verification; historical `5ef039c` baseline `2026-12-14` UTC and retained `a6cce2f` full overlay `2026-12-13` UTC preserved below)
> **Secrets / raw screens**: Redacted; only structured Q27 metadata, markers, ask IDs, locations, SQLite timestamps, durations, SHA-256 digests, and cleanup counts are recorded.

---

## 1. Executive Summary

| Host / Surface | Client | Candidate Revision | Overall Status | Scenarios Passed | Total Duration | Cleanup |
| --- | --- | --- | --- | --- | --- | --- |
| `herdr 0.9.5` (isolated headless session) | `codex-cli 0.177.3` | **`8dd8ab2`** | **PASS** (exit `0`) | **4 / 4** (strict S1–S4, zero fallback, `F3` authenticated run context) | `108,516 ms` | `created=4, removed=4, retained=0, errors=0` |
| `hc 0.1.23` (isolated `herdr-core` backend) | `codex-cli 0.177.3` | **`8dd8ab2`** | **PASS** (exit `0`) | **4 / 4** (strict S1–S4, zero fallback, live `hc get` PID backfill cleanup) | `124,922 ms` | `created=4, removed=4, retained=0, errors=0` |
| Combined live selftest (`--host all --client codex`, `st_4d09e5f0…`) | `codex-cli 0.177.3` | **`8dd8ab2`** | **PASS** (exit `0`) | **8 / 8** | `233,552 ms` | `created=8, removed=8, retained=0, errors=0` |
| Dual-host live `spawn`/`dismiss` (`herdr` F8 + Option A; `hc` F6 busy protection) | `codex-cli 0.177.3` | **`8dd8ab2`** | **PASS** | `herdr` unnamed auto-claim + pre-turn-1 `host_terminal` -> turn-1 in-place `host_session` + immediate pre-turn-1 `dismiss`; `hc` live `working` exit `11` -> idle exit `0` | Live isolated sessions | Both isolated session/core torn down cleanly |
| `Herdr.app 0.1.21` Native Smoke Test (Chinese card + sub-agent `tell`/`ask`/`reply`/`dismiss`) | `codex-cli 0.177.3` | **`8dd8ab2`** | **PASS (SMOKE)** | Chinese card `烟测甲`/`smoke-a`, nested `smoke-b`, real `tell` + `ask`/`reply`/`result`, `dismiss` & `space.close` | Live unfocused space `pm-r2-smoke` | `spaces=[]`, `errors=[]`, `terminals=[]`, clean quit |
| **`Herdr.app 0.1.21` Full Live GUI Overlay** *(Historical Retained; `mods/patmat/main.js` unchanged)* | `codex-cli 0.177.3` | `a6cce2f` | **PASS (HISTORICAL RETAINED)** | **8 / 8 GUI checks** (`who`/sidebar/overlay parity, Chinese cards, `--doing ""`, live `ask`/`reply`/`result`, `spawn`/`dismiss`, `pane.focus`/`terminal.peek`, `dsh` exclusion, `/exit` shell exclusion) | Live GUI session | Reverse-order teardown clean; `mods/patmat` restored (exact SHA-256) |

> [!NOTE]
> **Latest R2 Same-Version Candidate Refresh (`8dd8ab2`, `H' = ce36070e…`)**:
> 1. **Transparent Intermediate `eb7a109` Rollback Note**: An initial R2 Stage B Batch 4B Codex run on intermediate candidate `eb7a109` (`st_17d229b656c651758b1b0ca53438ae0d`, daemon `d_0b0246ba6fa53e29c3b542659edd27e7`, binary SHA-256 `ac015cd4…`) passed `herdr` `4/4` (`created=4, removed=4`) and all `4/4` `hc` Q&A scenarios, **but caught a real live `hc 0.1.23` interoperability defect**: `hc run --bg --json` omits `pid`, causing `T4`'s tightened fail-closed cleanup to refuse cleanup (`cleanup_failed`, `expected process_pid missing`, `created=4, removed=0, retained=4`, `workspace_retained=/private/tmp/patmat-selftest-17d229b6-1c3c75-hc-codex`). Commits `afe22a21` + `8dd8ab22` added verified `hc get --json` PID/start-time backfill (without weakening fail-closed cleanup), `eb7a109` was retired, and **100% of CI and Stage B live runs were re-executed from scratch on `8dd8ab2` (`H'`) with zero reuse of `eb7a109`**.
> 2. **Full `8dd8ab2` Live Refresh**: Codex dual-host S1–S4 selftest passed **`8/8`** (`st_4d09e5f02ab23cd5cd2a2724d9e60bc5`, `client_build_revision == daemon_build_revision == "8dd8ab2"`, binary SHA-256 `ce36070e…78a63`, `233,552 ms`, `created=8, removed=8`), alongside fresh `8dd8ab2` dual-host `spawn`/`dismiss` and a lightweight `Herdr.app 0.1.21` native smoke test. Historical `5ef039c` (`st_2204b371…`), `4395b4b` (`st_9b764444…`), and retained `a6cce2f` full `8/8` GUI overlay evidence are preserved below.

---

## 1A. R2 Stage B Locked Candidate (`8dd8ab2`, `H' = ce36070e…`) Live Refresh — Codex S1–S4, Dual-Host `spawn`/`dismiss` & `Herdr.app` Smoke

### 1A.1 Live Codex Dual-Host S1–S4 (`st_4d09e5f02ab23cd5cd2a2724d9e60bc5`, `8dd8ab2`)
- **Daemon & Provenance**: `d_ae5a605267d0e7ea345834c302104ddd` (`PID 54871`, `patmat 0.1.0`, `build_revision == client_build_revision == daemon_build_revision == "8dd8ab2"`, `client_binary_sha256 == daemon_binary_sha256 == ce36070e4193933ea73e6e188117babebe82a81864ede5e8f46982f648d78a63`).
- **Duration & Cleanup**: `233,552 ms` total (`herdr`: `108,516 ms`, `hc`: `124,922 ms`); cleanup `created=8, removed=8, retained=[], closed_bindings=0, errors=[]` (`4/4` per host, proving `hc 0.1.23` `hc get` PID backfill end-to-end).

| Host (Nonce) | Scenario | Status | Ask ID(s) | Delivery State | Reply SHA-256 | Duration |
| --- | --- | --- | --- | --- | --- | ---: |
| `herdr 0.9.5` (`4cc87410796ef5ea`) | S1 `round_trip_initiate` | **PASS** | `selftest-a-0fa33eb03df67020138766d771d280ba` | `unknown` | `f699110eee2562cf47b08bdd82ad866994f2cc6564e0c317a95785be98994dea` | `28,196 ms` |
| `herdr 0.9.5` | S2 `round_trip_receive` | **PASS** | `selftest-r-75f8601711899a2948f663763c420518` | `sending` | `853538e05fabd637acb3df43354a57fc624fc1a0310230399843d9a1ff52200a` | `23,797 ms` |
| `herdr 0.9.5` | S3 `concurrent_reverse_order` | **PASS** | A: `selftest-a-7d83c3dfe17bbc19578806ef788b8c47`<br>B: `selftest-b-b27c48df485959a36adf81135631aef3` | `unknown`; `reply_order=["selftest-b","selftest-a"]` | A: `09b0671d…ed11d8`<br>B: `9865e1f9…cefc1b` | `17,072 ms` |
| `herdr 0.9.5` | S4 `stop_waiter_reconnect` | **PASS** | `selftest-a-45c95f3c0676d153857a4098438dedbd` | `unknown`; `selftest_unknown_wait` `0->1->0` (`1797334797014 < 1797334797049 < 1797334801536`) | `7e40ace72b41e8d1f9e97d7f0d360464bc1201977fed9dfa4043b8922b4cb50b` | `11,393 ms` |
| `hc 0.1.23` (`76aa71dbf8b9d727`) | S1 `round_trip_initiate` | **PASS** | `selftest-a-6451cf3524206004f2d353d58c59fa26` | `delivered` | `c1cfcd494ed9b18e204ffc3be5d8cefe3be73a347d50c546890b311e931fa4d2` | `52,212 ms` |
| `hc 0.1.23` | S2 `round_trip_receive` | **PASS** | `selftest-r-a9d3317838e9afbcc22caca9c55d6595` | `delivered` | `14abbda1d6b68d3d49c9ba1d8be66b86d1035544ecda9e4f79d1594c0102c717` | `36,114 ms` |
| `hc 0.1.23` | S3 `concurrent_reverse_order` | **PASS** | A: `selftest-a-60d8fc5e0f0a8575151fc3c7e8324638`<br>B: `selftest-b-f004153c45d04261b2e2e5acc1b45b08` | `delivered`; `reply_order=["selftest-b","selftest-a"]` | A: `99979081…52c319`<br>B: `7d60f0a0…ccc883` | `17,078 ms` |
| `hc 0.1.23` | S4 `stop_waiter_reconnect` | **PASS** | `selftest-a-2cafbd480c2047fd364cd87630ea89de` | `delivered`; `ordinary_get_result` `0->1->0` (`1797334912793 < 1797334912809 < 1797334921936`) | `378826e675c989aa9f8057e9f6ac3a5882b95bdd373fca6852ef2bd617469fe0` | `15,188 ms` |

### 1A.2 Dual-Host Live `spawn`/`dismiss` & `Herdr.app 0.1.21` Native Smoke (`8dd8ab2`)
- **`herdr 0.9.5` (`pm-b4a-x2-h-34111`, `ws_7e3089136d2ea1dc95efc1b6b87dae21`, daemon `d_cd6d897155ebbbd43e1c95da3379e5ea`) — PASS**:
  - **F8 auto-claim**: unnamed `x2parent` (`w1:p1`, `0` prior DB rows) called formal stdio MCP `spawn` -> auto-claimed `i_35007d45d340dd0d1dd616c88195dd5a` (`name="x2parent"`, `sid="01a27976-3327-7dd1-84fd-554064550550"`).
  - **Option A turn-1 in-place upgrade + `dismiss`**: `x2child` (`w1:p2`/`w1:t2`, `op_04b41a0dc49547ae3fd2c34fdb8dbf96`, `i_93f2ac343c11c0863c1fd8db99c0ffa2`) bound pre-turn-1 as `host_terminal` (`term_662aa75f59dde2`), upgraded in place after 1 warmup turn to the exact same `instance_id` (`host_session` `v1:term_662aa75f59dde2:01a27976-4e06-7941-a8bc-b87bd2dea169`), and dismissed (`op_13501993fdf95889ccac10d5aebfc9b3`, exit `0`, `closed_tab=true`).
  - **Option A immediate pre-turn-1 `dismiss`**: `x2child2` (`w1:p3`/`w1:t3`, `op_1c044b526d6b8f1c71acca1ae3765e54`, `i_e246cac621cf89dc547971d7f1ea9e5c`, `host_terminal` `term_662aa76a7660a3`) dismissed immediately with zero warmup (`op_add297ea48aec648a50fc6008353067a`, exit `0`, `closed_tab=true`).
- **`hc 0.1.23` (isolated core `18a7e57d58eb9957383770fa597cd991`, `ws_44267a08f9482e2bc67df9b64948c305`, daemon `d_6508168c017fa4ced75863e09f18ce0b`) — PASS**:
  - **F6 busy protection**: spawned `x2child` (`t2`, `i_147f4269ac0c0ea836e52829c893c1f8`, `op_ffa24777503b75be929c9a5544c910d5`); while genuinely `working` (polls `1..49`), `dismiss x2child` (no `--force`) rejected exit **`11`** (`child_working`, `stage="protection"`); at poll `50` (`done`), `dismiss x2child` succeeded exit **`0`** (`op_8860c35048d6d57fb061c28a7f8a8740`) and vanished from both `patmat who` and `hc ls`.
- **`Herdr.app 0.1.21` Lightweight Native Smoke Test (daemon `d_8e4e38cb895be12f41d82264083c75cb`, `ws_3a87e3f99d29a0ebfcb64563f565ce9a`, unfocused space `pm-r2-smoke` `sp0fa656ad0695f029a4d8f611f2a1ed2f`) — PASS**:
  - Chinese card (`烟测甲` / `smoke-a` / `前端联调` / `验证中文名片显示`, `t2g`, `op_16abfdc4202177d7b6ea48b89865e093`, `i_599a2d05e50aadf24e810421ff132dd6`, exit `0`) verified across `hc get`, `patmat who`, and `herdr-app status` (`errors=[]`).
  - Spawned `smoke-b` (`t2h`, `烟测乙`, role `问答验证`, `i_ac1047d1fef54e87e7f6ef7f0b6d4505`, `op_0a35b983173855a6a28fc58fe8d870d4`, nested `t2g.sub_agents=["t2h"]`), executed real `tell` (`smoke-a-9237cfdda4d922ca296ec97cd8fcccce`, `op_0b895e7c10fab079a6d9d96dd116dbca`, `delivered`/`started`) and real `ask`/`reply`/`result` (`smoke-a-0e0b638c9c4829e1fe5684d5b9289cab`, `op_475d42896b08b7fdc8926ad14b0d5150`, `delivered`/`answered`, notif `claimed` (`pending` on `ask`, `claimed` on `result`), reply `"R2-X2-SMOKE-REPLY-OK 中文回复确认"`), then `dismiss smoke-b` (`op_5cc48fee44ca4284f18fa7aee0cc8603`, exit `0`, `sub_agents: []`) and clean `space.close` (`spaces=[]`, `errors=[]`, `terminals=[]`). *(Supplements — without relabeling — the historical `a6cce2f` full `8/8` GUI overlay checks retained in Section 4.)*
- **Dotfile & Cleanup Integrity (`8dd8ab2`)**: `11/11` monitored user dotfiles SHA-256 identical pre vs post (see [issue-20-phase1-acceptance.md](./issue-20-phase1-acceptance.md)); `herdr` only `default`; `hc ls --all` `terminals: []`; `0` lingering `patmat-rs`/`selftest` processes.

---

## 1B. Historical Prior Candidate (`5ef039c`) Live Refresh — Codex S1–S4 & Dual-Host `spawn`/`dismiss` (Superseded by `8dd8ab2` Above)

### 1B.1 Live Codex Dual-Host S1–S4 (`st_2204b371e073a46ad9fc38c7b6e6c956`, `5ef039c`)
- **Daemon**: `d_2bb7a19be7ca31ad7ebd5f86b7b1e6de` (`patmat 0.1.0`, `build_revision="5ef039c"`, `client_binary_sha256 == daemon_binary_sha256 == 317b9a1166b3b9903013276e434b873e4cdcd491e5d25c643ef5ee98d3ebb553`).
- **Duration & Cleanup**: `229,669 ms` total (`herdr`: `105,197 ms`, `hc`: `124,422 ms`); cleanup `created=8, removed=8, retained=[], closed_bindings=0, errors=[]`.

| Host (Nonce) | Scenario | Status | Ask ID(s) | Delivery State | Reply SHA-256 | Duration |
| --- | --- | --- | --- | --- | --- | ---: |
| `herdr 0.9.5` (`17e2aa4821efa5ae`) | S1 `round_trip_initiate` | **PASS** | `selftest-a-76bccc377059a2c27c5e412b7bfbb03a` | `unknown` | `55c635de811bd016744b652676893bf21f4a447efd4faf7099c2d20f8d1996b2` | `25,383 ms` |
| `herdr 0.9.5` | S2 `round_trip_receive` | **PASS** | `selftest-r-ab750dfb09f87615cdc89434bc5969b9` | `sending` | `1285a77f4a27d10a5c0d1b4f070952aa64d71342c2a88d32422341e289b04418` | `21,276 ms` |
| `herdr 0.9.5` | S3 `concurrent_reverse_order` | **PASS** | A: `selftest-a-0ebc8e1f52d2ebc5509d3df1113bd2cc`<br>B: `selftest-b-d71d00146c8eb7758daccd580e322503` | `unknown`; `reply_order=["selftest-b","selftest-a"]` | A: `829667ce…267c49`<br>B: `afa45c9c…786721` | `19,243 ms` |
| `herdr 0.9.5` | S4 `stop_waiter_reconnect` | **PASS** | `selftest-a-d61ecae84547e734dfdb31e07cac42f0` | `unknown`; `selftest_unknown_wait` `0->1->0` (`1797243009559 < 1797243009592 < 1797243013576`) | `ebcb93b0e62a0050e78e68c8bc39909a713c8673f8eb4f5b42b0af0f18063b33` | `11,243 ms` |
| `hc 0.1.23` (`e64b75febf431318`) | S1 `round_trip_initiate` | **PASS** | `selftest-a-c8209b6880bea34e0271c12754efb3b6` | `delivered` | `045ad9ff37acaacad2a53c04a8f7127b0082da35d22359a4af97cbe86da39eb1` | `54,726 ms` |
| `hc 0.1.23` | S2 `round_trip_receive` | **PASS** | `selftest-r-1162a6df577d281af9a8bdb2bd083c36` | `delivered` | `8854d73a7b92299999517a04dc9777fc04f99d3e844f7407c8f681ebf949fab5` | `31,117 ms` |
| `hc 0.1.23` | S3 `concurrent_reverse_order` | **PASS** | A: `selftest-a-c51bc65eb0e7a6809de66c443f384128`<br>B: `selftest-b-76fd597729dc46f3ebf83374ebbd90f8` | `delivered`; `reply_order=["selftest-b","selftest-a"]` | A: `f8aacb44…25c6b8`<br>B: `75060d03…8b5d6` | `22,903 ms` |
| `hc 0.1.23` | S4 `stop_waiter_reconnect` | **PASS** | `selftest-a-be90a8c86404504c2a9d1a7da7c5f7a4` | `delivered`; `ordinary_get_result` `0->1->0` (`1797243130689 < 1797243130706 < 1797243136579`) | `0822c0edb95171e6ae651662b95765ce3367e0d708a590a7b9b566a895dc4142` | `11,795 ms` |

### 1B.2 Dual-Host Live `spawn`/`dismiss` Verification (`5ef039c`, Daemon `d_50f0945c27c0b05eb76b04b8a430b01c`)
- **`herdr 0.9.5` (`ws_9d66c33f4bd9df358b318742607ced4b`, F8 + Option A `5ef039c`) — PASS**:
  - Unnamed Codex parent `w1:p1` called MCP `spawn` as its first `patmat` call -> auto-claimed `name="b4parent"` and `tokens.sid="01a27412-89b0-7491-966b-188ea8e31d26"` (**F8**).
  - Child `b4child` (`w1:p2`/`w1:t2`, `op_2abd0003…`, `i_e6551c0bcf07684f57504e5bc8ed7815`) bound pre-turn-1 as `host_terminal` (`term_66295690c0ec52`), upgraded **in place** on turn 1 to the exact same `instance_id` (`host_session`, `v1:term_66295690c0ec52:01a27412-bd38-7481-83de-bdb3782b4150`), and dismissed cleanly (`op_1b932e43…`, exit `0`, `closed_tab=true`).
  - Second child `b4child2` (`w1:p3`/`w1:t3`, `op_1cbf06d7…`, `i_aaf6a094b73bb3014fbcc4d09ad8b702`) dismissed **immediately pre-turn-1** with zero warmup prompts (`op_be4fabf2…`, exit `0`, `closed_tab=true`).
- **`hc 0.1.23` (`ws_5595dfafe05b5ddb19ce0c1d1fa83476`, isolated core `5ccd2ff1…`, F6 Busy Protection) — PASS**:
  - Spawned child `t2` (`b4child`, `i_920411187ba5dab84099c3a1496f3b3e`); while genuinely `working` (polls `1..32`), `patmat dismiss b4child` (no `--force`) rejected with exit **`11`** (`child_working`, `stage="protection"`); after returning to `done` (poll `33`), normal `patmat dismiss b4child` succeeded exit **`0`** (`op_d01dc4f6…`) and disappeared from both `patmat who` and `hc ls`.
- **Dotfile & Cleanup Integrity**: `11/11` monitored user dotfiles SHA-256 identical pre vs post (see [issue-20-phase1-acceptance.md](./issue-20-phase1-acceptance.md)); `herdr` only `default`; default `herdr-core` PID `23039` untouched.

---

## 2. Historical Phase B v3 Live Execution Command & Isolation Guardrails (`4395b4b`, Superseded by `5ef039c` Above)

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

## 3. Historical Phase B v3 Scenario Evidence (`st_9b7644444930bd3f1fc12f2123e6a2b7`, `4395b4b`)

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

## 4. Historical Retained `Herdr.app 0.1.21` GUI Verification (`a6cce2f`; `mods/patmat/main.js` Unchanged Since `a6cce2f`)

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
