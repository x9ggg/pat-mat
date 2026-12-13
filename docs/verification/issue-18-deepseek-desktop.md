# Issue #18 Verification Report — DeepSeek Harness Desktop (`deepseek-desktop`)

- **Issue**: `#18` (`[15] DeepSeek Desktop 接入`)
- **Client ID**: `deepseek-desktop` (`mgr:deepseek-desktop`, `pane_id=null`, `session_id=null`)
- **Target Application**: `/Applications/DeepSeek Harness.app` (`0.3.0-rc.1`, `com.deepseek.dsh`, Team `NAN929V4UM`)
- **Base Branch**: `phase1-integration` (`1e4ddef03cf5e0d709074560a16731c7bef7a310`)
- **Independence**: Completely independent of Issue `#15` (`dsh` CLI `0.2.2-rc.5`); no `dsh` peer is required, and `dsh` CLI results **never** substitute for DeepSeek Desktop.
- **Autonomous Safety Compliance (ruling #83 Part 2)**: Zero GUI automation (`cmux-cua`/AppleScript/Accessibility), zero app launches/restarts, zero Touch ID / LocalAuthentication triggers, zero modifications to real `~/.dsh/profiles/desktop/*` or `cordis.patch.yml`, and zero paid prompts executed.

---

## 1. Standardized Evidence Matrix (Ruling #83 Section 6)

| 证据层 | herdr | hc / Herdr app |
|---|---|---|
| Code implementation | PASS (`crates/patmat/src/desktop/deepseek.rs`, `policy_version=1`) | PASS (`crates/patmat/src/desktop/deepseek.rs`, `policy_version=1`) |
| Offline contract tests | PASS (`desktop::deepseek` 3/3 unit tests; `desktop::*` 11/11) | PASS (`desktop::deepseek` 3/3 unit tests; `desktop::*` 11/11) |
| Isolated daemon + MCP | ISOLATED MCP PASS (`tests/desktop_deepseek.rs` 4/4, real `patmat-rs mcp --manage --client deepseek-desktop` + isolated daemon + mock `herdr`) | ISOLATED MCP PASS (`tests/desktop_deepseek.rs` 4/4, real `patmat-rs mcp --manage --client deepseek-desktop` + isolated daemon + mock `hc`) |
| Native application signature | PASS (read-only user-session `codesign --verify --strict --verbose=2`: `valid on disk`, `satisfies its Designated Requirement`; note: earlier sandboxed probe reported `CSSMERR_TP_NOT_TRUSTED` due to sandbox trustd — human runbook re-verifies in user session) | PASS (same `/Applications/DeepSeek Harness.app` `0.3.0-rc.1` bundle verification) |
| Real launcher provenance | PASS (Phase C live: `patmat-rs` ← `Contents/MacOS/DeepSeek Harness` (`dsh-desktop-host`) ← `Contents/MacOS/DeepSeek Harness`, `1 active connection(s)`; direct shell denied `[]` / `auth_denied`) | PASS (same verified `0.3.0-rc.1` direct `dsh-desktop-host` chain) |
| Real Desktop roundtrip | PASS (Phase C live: `herdr/patmat-desk-verify/desk-herdr@w1:p1`, non-`dsh` `codex 0.177.3`, `ask_id=mgr-94e3219bafdf0f3f41e4a32ace52b189`, nonce `DSH-DESK-HERDR-20261214-0142A`, `delivery_unknown` truthfully returned without resend, independent `get_result` recovered exact token) | PASS (Phase C live: `hc/app/desk-hc@t23`, non-`dsh` `codex 0.177.3`, `ask_id=mgr-fde52d747ec41e513b949f53e7a5cf26`, nonce `DSH-DESK-HC-20261214-0142B`, first reply + independent `get_result` exact match) |
| Real disable / reconnect / revoke | PARTIAL (Phase C live: Connectors UI toggle OFF dropped `1 -> 0` live without restart; UI `编辑 patmat-manage → 删除` restored `~/.dsh/profiles/desktop/cordis.patch.yml` to exact original SHA-256 `0e56f8ac9f2543ffe7865607dbed258e3ac8f043c22eb2294ec694e997df05fb`. Full live disconnect/late-reply/reconnect and live `manage revoke` sub-checks remain **UNVERIFIED — pending dedicated run**, not inferred from disable alone.) | PARTIAL (same live toggle OFF + UI delete SHA-256 proof; live disconnect/late-reply/reconnect & revoke sub-checks remain **UNVERIFIED — pending dedicated run**) |
| Ticket acceptance | PARTIAL LIVE PASS (live 2-host Q&A + provenance + UI toggle/delete SHA-256 verified; awaiting dedicated live late-reply/reconnect & revoke confirmation) | PARTIAL LIVE PASS (same) |

> **Evidence boundary**: `ISOLATED MCP PASS` proves the real compiled `patmat-rs` binary, real isolated Rust daemon, real `evaluate_origin_with_invariants` + `DeepSeekDesktopProfile::evaluate_origin` pipeline, and mock `herdr`/`hc` hosts. It is **not** `REAL DESKTOP PASS`.

---

## 2. Read-Only Inspection Evidence (`/Applications/DeepSeek Harness.app`)

Inspected read-only on 2026-12-13 without launching, restarting, or modifying the app or user dotfiles (captured in `crates/patmat/tests/fixtures/desktop/deepseek/bundle_inspection.json`):

| Observation | Exact Observed Value |
|---|---|
| `CFBundleShortVersionString` / `CFBundleVersion` | `0.3.0-rc.1` (distinct from `dsh` CLI `0.2.2-rc.5`) |
| `CFBundleIdentifier` | `com.deepseek.dsh` |
| `CFBundleExecutable` | `DeepSeek Harness` (`Contents/MacOS/DeepSeek Harness`) |
| Signing `Identifier` (`kSecCodeInfoIdentifier`) | `com.deepseek.dsh` |
| `TeamIdentifier` | `NAN929V4UM` (`Developer ID Application: Hangzhou DeepSeek Artificial Intelligence Co., Ltd`) |
| Designated requirement | `identifier "com.deepseek.dsh" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = NAN929V4UM` |
| `codesign --verify --strict --verbose=2` | `/Applications/DeepSeek Harness.app: valid on disk`, `satisfies its Designated Requirement` (control `/bin/ls` also valid) |
| Observed running process tree (`ps`, read-only) | Main Electron GUI `Contents/MacOS/DeepSeek Harness` (PID 92096, PPID 1) spawns Electron-owned desktop backend child `Contents/MacOS/DeepSeek Harness --expose-internals .../dsh-desktop-host/lib/index.js ... ~/.dsh/profiles/desktop ...` (PID 92166, PPID 92096), plus Electron helpers (`DeepSeek Harness Helper.app` `--type=utility`/`--type=gpu-process` and `DeepSeek Harness Helper (Renderer).app` `--type=renderer`) |
| Allowed signed intermediate helper | `Contents/Frameworks/DeepSeek Harness Helper.app/Contents/MacOS/DeepSeek Harness Helper` (`Identifier=com.deepseek.dsh.helper`, `TeamIdentifier=NAN929V4UM`, Apple Developer ID) |
| Rejected in-bundle binaries | `DeepSeek Harness Helper (Renderer).app` (`com.deepseek.dsh.helper.Renderer`), `(GPU).app` (`com.deepseek.dsh.helper.GPU`), `(Plugin).app` (`com.deepseek.dsh.helper.Plugin`), `Contents/Resources/runtime/cli/link-entry` (`Identifier=link-entry`, Team `NAN929V4UM` — CLI shim), `Contents/Resources/runtime/bin/node` (unsigned shell wrapper), `Contents/Resources/runtime/cli/bin/dsh` (unsigned shell script) |
| Desktop config surface | In-app Connectors UI (`插件 → 实验性插件 → 启用连接器 (@deepseek-ai/dsh-client-ui-connectors) → 插件 → 连接器 → 添加 MCP 服务器`, transport `本地命令`); `RegistrationFormat::SettingsUi` / `ConfigIsolation::InAppSettingsOnly` — zero invented config paths and zero manual edits to `~/.dsh/profiles/desktop/cordis.patch.yml` (UI add/remove restored exact SHA-256 `0e56f8ac9f2543ffe7865607dbed258e3ac8f043c22eb2294ec694e997df05fb`) |

---

## 3. Automated Checks Executed & Results

| Command | Result | Details |
|---|---|---|
| `cargo fmt --all -- --check` | PASS | Clean formatting across workspace |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | PASS | 0 warnings |
| `cargo build --locked --release --package patmat --bin patmat-rs` | PASS | Release binary built cleanly |
| `cargo test --workspace --locked --features test-support --test desktop_deepseek` | ISOLATED MCP PASS | **4 passed, 0 failed** (`deepseek_desktop_cross_session_roundtrip_both_hosts_and_electron_helper_chain`, `deepseek_desktop_standalone_settings_registration_and_cli_node_launcher_rejection`, `deepseek_desktop_lifecycle_disconnect_reconnect_revocation_and_failure_scenarios`, `deepseek_desktop_credential_rotation_failed_repair_preservation_and_redaction`) |
| `cargo test --workspace --all-features --locked` | PASS | **117 passed, 0 failed** (`patmat` lib 11/0 incl. `desktop::deepseek` 3/0, `patmat-rs` bin 13/0, `ask_reply` 5/0, `card_tell` 2/0, `daemon` 4/0, `desktop_deepseek` 4/0, `doctor` 2/0, `management_integration` 8/0, `selftest` 5/0, `spawn_dismiss` 3/0, `wait_result` 5/0, `patmat-core` 32/0, `patmat-host` 5/0, `patmat-proto` 8/0, `patmat-store` 10/0) |
| `/bin/bash tests/run.sh` | PASS | `ALL TESTS PASSED.` (default + `--all-features` Rust 117/0 + 9/9 Bash suites 62/0; note `shellcheck` is not installed locally) |
| `pgrep -fl patmat-rs` | PASS | Clean — 0 stray `patmat-rs` processes |

### Key Scenarios Verified in `crates/patmat/tests/desktop_deepseek.rs`

1. **Cross-session non-`dsh` roundtrip on both `herdr` and `hc`**: discovers 5 non-`dsh` targets across `herdr/alpha`, `herdr/beta`, and `hc/app`; rejects ambiguous `db`; sends unique nonces to `herdr/beta/qa@w1:p3` and `hc/app/ops@t1`; verifies `from.type=management`, `from.id=mgr:deepseek-desktop`, `pane_id=null`, `session_id=null`, `ConnectionLocal` `v_...`; receives explicit replies and performs independent re-queries by original `ask_id`; validates both direct `Contents/MacOS/DeepSeek Harness` and signed `DeepSeek Harness Helper` launch chains; ignores generic `_meta` and `x-codex-turn-metadata` (P0-C).
2. **Standalone Settings UI registration & CLI/node launcher rejection**: validates `RegistrationFormat::SettingsUi` + `ConfigIsolation::InAppSettingsOnly` with zero credentials; proves temp-HOME `~/.dsh/profiles/desktop/cordis.patch.yml` and `~/.dsh/profiles/web/cordis.yml` remain byte-for-byte untouched with zero invented files; proves 11 disallowed launch chains (`dsh` external/bundled, `node` external/bundled unsigned & same-Team signed, bundled `link-entry` same-Team signed, Electron Renderer/GPU/Plugin helpers, unsigned Electron helper, wrong anchor executable) plus outside-host ordinary `patmat mcp` all return `tools/list -> []`, `auth_denied`, and zero deliveries.
3. **Lifecycle, disconnect/reconnect, revocation, and failures**: rejects wrong bundle ID `com.deepseek.desktop`, wrong Team ID, and ad-hoc bundle on pairing; rejects unpaired desktop MCP; verifies start (`active_connections=1`) -> ask -> disconnect (`active_connections=0`) -> late reply while offline -> reconnect (`active_connections=1`) -> `get_result` preserving original `connection_id`/`conversation_id`; verifies `stale_instance`, `target_not_found`, blocked target, immediate revocation on open & new sessions, history recovery after re-pair, and unreachable daemon zero-fallback failure.
4. **Credential rotation, failed re-pair preservation, and redaction**: failed re-pair (`com.deepseek.desktop`) preserves active gen-1 credential; valid re-pair rotates credential and invalidates open gen-1 sessions on both `tools/call` and `tools/list`; credentials, message bodies, and raw spoofed `_meta` keys never leak into `manage connections` or `daemon status`.

---

## 4. Human Acceptance Checklist & Live Evidence Sheet (Ruling #83 Section 6)

Follow `docs/desktop/deepseek.md` during the human-authorized Touch ID & GUI acceptance run.

### Checklist

- [x] Confirm candidate `build_revision` (`phase1-integration@4395b4b7ff500b088b6d81e99ebe196c76e1690e`), DeepSeek Harness Desktop version (`0.3.0-rc.1`), `herdr 0.9.5` / `hc 0.1.23` (`Herdr.app 0.1.21`), and `daemon_id` (`d_e2adecf3299b74207a442d658c933e02`).
- [x] Re-verify `/Applications/DeepSeek Harness.app` signature in normal user macOS session (`codesign --verify --strict --verbose=2`).
- [x] Confirm explicit authorization for paid model calls and Connectors UI registration changes.
- [x] Record pre-change state of `~/.dsh/profiles/desktop/cordis.patch.yml` (`0e56f8ac9f2543ffe7865607dbed258e3ac8f043c22eb2294ec694e997df05fb`) and `~/.dsh/.credentials.yaml` (`7f3ce8837fe6a2053f15b64c33ac1de5ec82a59467e434b3e1b4208a3ba637f7`), confirming zero manual edits to `cordis.patch.yml`.
- [x] Run `patmat manage pair deepseek-desktop --app "/Applications/DeepSeek Harness.app"` and complete human Touch ID / LocalAuthentication.
- [x] Register `patmat-manage` via DeepSeek Harness Desktop Connectors UI (`插件 → 实验性插件 → 启用连接器 (@deepseek-ai/dsh-client-ui-connectors) → 插件 → 连接器 → 添加 MCP 服务器`, transport `本地命令`, Command = verified `patmat-rs` absolute path, Args = `["mcp","--manage","--client","deepseek-desktop"]`, empty env/credentials) and confirm `「运行本地命令？」`.
- [x] Inspect live parent PID chain (`ps -axo pid,ppid,comm`) of `patmat-rs mcp --manage --client deepseek-desktop` — observed direct `Contents/MacOS/DeepSeek Harness` (`dsh-desktop-host`) -> `Contents/MacOS/DeepSeek Harness` (`1 active connection(s)`), and confirmed direct shell launch gets `[]` / `auth_denied`.
- [x] From a real DeepSeek Harness Desktop conversation, call `list_agents` and confirm non-`dsh` targets across `herdr` and `hc` (strictly 3 tools exposed).
- [x] Select a real non-`dsh` target in `herdr`, send a unique nonce (`DSH-DESK-HERDR-20261214-0142A`) via `ask_agent`, and record `ask_id` (`mgr-94e3219bafdf0f3f41e4a32ace52b189`).
- [x] Observe the prompt in the real `herdr` target pane, have the target reply explicitly by `ask_id`, and independently re-query via `get_result` (exact token match).
- [x] Repeat the live roundtrip + independent `get_result` against a real non-`dsh` target in `hc` / Herdr app (`mgr-fde52d747ec41e513b949f53e7a5cf26`, nonce `DSH-DESK-HC-20261214-0142B`).
- [ ] Test live disconnect -> late reply while offline -> reconnect -> `get_result` by original `ask_id` (not yet executed live in Phase C; do not infer from toggle OFF alone).
- [x] Disable `patmat-manage` via Connectors UI toggle OFF (`1 -> 0 active connection(s)` live without app restart) and remove via `编辑 patmat-manage → 删除`, confirming `~/.dsh/profiles/desktop/cordis.patch.yml` returned to exact original SHA-256 (`0e56f8ac9f2543ffe7865607dbed258e3ac8f043c22eb2294ec694e997df05fb`).
- [ ] Run live `patmat manage revoke deepseek-desktop`, verify `auth_denied` after revocation, and confirm historical results remain stored in SQLite (not yet executed live in Phase C).
- [x] Record cleanup/final user-chosen configuration state (experimental `连接器` toggled OFF, `cordis.patch.yml` and `.credentials.yaml` SHA-256 unchanged, `0 active connection(s)`).

### Live Evidence Recording Sheet (Phase C — 2026-12-13 UTC)

| Field | herdr Live Run | hc / Herdr app Live Run |
|---|---|---|
| `build_revision` | `phase1-integration@4395b4b7ff500b088b6d81e99ebe196c76e1690e` | `phase1-integration@4395b4b7ff500b088b6d81e99ebe196c76e1690e` |
| DeepSeek Desktop version | `0.3.0-rc.1` (`com.deepseek.dsh`, Team `NAN929V4UM`) | `0.3.0-rc.1` (`com.deepseek.dsh`, Team `NAN929V4UM`) |
| Host version | `herdr 0.9.5` | `Herdr.app 0.1.21` / `hc 0.1.23` |
| `daemon_id` | `d_e2adecf3299b74207a442d658c933e02` (PID `75361`) | `d_e2adecf3299b74207a442d658c933e02` (PID `75361`) |
| Observed launcher PID chain | `42392 (patmat-rs) <- 92166 (DeepSeek Harness / dsh-desktop-host) <- 92096 (DeepSeek Harness)` | `42392 (patmat-rs) <- 92166 (DeepSeek Harness / dsh-desktop-host) <- 92096 (DeepSeek Harness)` |
| Unique marker / nonce | `DSH-DESK-HERDR-20261214-0142A` | `DSH-DESK-HC-20261214-0142B` |
| `ask_id` | `mgr-94e3219bafdf0f3f41e4a32ace52b189` (`op_f502d07166502ec36ea1d4bec4451fe1`) | `mgr-fde52d747ec41e513b949f53e7a5cf26` |
| Target instance (`host/session/name@pane`) | `herdr/patmat-desk-verify/desk-herdr@w1:p1` (`codex 0.177.3`, non-`dsh`) | `hc/app/desk-hc@t23` (`codex 0.177.3`, non-`dsh`) |
| First reply observed location | `herdr` returned `delivery_unknown` (`agent_prompt_stalled`) without resend; reply persisted `saved_at=1797185010331` and retrieved via `get_result` in DeepSeek GUI | DeepSeek Desktop GUI (`delivery=delivered`, `execution=started`, `saved_at=1797185016094`) |
| Independent `get_result` re-query location | DeepSeek Desktop GUI (`wait_seconds=30` -> exact `DSH-DESK-HERDR-20261214-0142A`, `from_id=mgr:deepseek-desktop`, `pane_id=null`) | DeepSeek Desktop GUI (`wait_seconds=30` -> exact `DSH-DESK-HC-20261214-0142B`, `from_id=mgr:deepseek-desktop`, `pane_id=null`) |
| Elapsed time | `4.0s` (`created_at=1797185006324` -> `saved_at=1797185010331`) | `3.8s` (`created_at=1797185012285` -> `saved_at=1797185016094`) |
| Evidence source | `REAL DESKTOP` (Phase C GUI Q&A PASS; late-reply/reconnect & revoke sub-checks still pending) | `REAL DESKTOP` (Phase C GUI Q&A PASS; late-reply/reconnect & revoke sub-checks still pending) |
| Cleanup result | Toggle OFF `1 -> 0` live + UI `编辑 patmat-manage → 删除` + experimental `连接器` OFF; `cordis.patch.yml` SHA-256 `0e56f8ac9f2543ffe7865607dbed258e3ac8f043c22eb2294ec694e997df05fb` unchanged | Same (`0 active connection(s)`, zero manual edits) |
