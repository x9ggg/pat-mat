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
| Real launcher provenance | UNVERIFIED — awaiting human Touch ID & GUI run | UNVERIFIED — awaiting human Touch ID & GUI run |
| Real Desktop roundtrip | UNVERIFIED — awaiting human Touch ID & GUI run | UNVERIFIED — awaiting human Touch ID & GUI run |
| Real disable / reconnect | UNVERIFIED — awaiting human Touch ID & GUI run | UNVERIFIED — awaiting human Touch ID & GUI run |
| Ticket acceptance | PENDING (code ready for human acceptance queue; cannot close Issue #18 until live Touch ID & GUI rows pass) | PENDING (code ready for human acceptance queue; cannot close Issue #18 until live Touch ID & GUI rows pass) |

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
| Desktop config surface | Settings UI (`dsh-mcp-manager`); `~/Library/Application Support/@deepseek-ai/dsh-desktop/desktop/settings.json` contains only version metadata and `~/.dsh/profiles/desktop/cordis.patch.yml` has no MCP entries — zero invented config paths and zero `cordis.patch.yml` writes |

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

- [ ] Confirm candidate `build_revision`, DeepSeek Harness Desktop version (`0.3.0-rc.1`), `herdr`/`hc` versions, and `daemon_id`.
- [ ] Re-verify `/Applications/DeepSeek Harness.app` signature in normal user macOS session (`codesign --verify --strict --verbose=2`).
- [ ] Confirm explicit authorization for paid model calls and Settings UI registration changes.
- [ ] Record pre-change state of `~/.dsh/profiles/desktop/` and confirm zero manual edits to `cordis.patch.yml`.
- [ ] Run `patmat manage pair deepseek-desktop --app "/Applications/DeepSeek Harness.app"` and complete Touch ID / LocalAuthentication.
- [ ] Register `patmat-manage` in DeepSeek Harness Desktop Settings -> MCP (`dsh-mcp-manager`) using the credential-free fields and reload/restart DeepSeek Harness Desktop.
- [ ] Inspect live parent PID chain (`ps -axo pid,ppid,comm`) of `patmat-rs mcp --manage --client deepseek-desktop` to verify whether `dsh-desktop-host` (`Contents/MacOS/DeepSeek Harness`) spawns `patmat-rs` directly (`main_app_direct`) or via `DeepSeek Harness Helper` (`electron_helper`), and confirm CLI/terminal launch gets `[]`/`auth_denied`. (If live run confirms strictly direct launch with zero helper hop, tighten `allowed_helpers` in a follow-up.)
- [ ] From a real DeepSeek Harness Desktop conversation, call `list_agents` and confirm non-`dsh` targets across `herdr` and `hc`.
- [ ] Select a real non-`dsh` target in `herdr`, send a unique nonce via `ask_agent`, and record `ask_id`.
- [ ] Observe the prompt in the real `herdr` target pane, have the target reply explicitly by `ask_id`, verify first reply in DeepSeek Desktop, and independently re-query via `get_result`.
- [ ] Repeat the live roundtrip + independent `get_result` against a real non-`dsh` target in `hc` / Herdr app.
- [ ] Test disconnect -> late reply while offline -> reconnect -> `get_result` by original `ask_id`.
- [ ] Disable `patmat-manage` in DeepSeek Harness Desktop Settings, verify `active_connections` drops to `0` and calls stop working.
- [ ] Run `patmat manage revoke deepseek-desktop`, verify `auth_denied` after revocation, and confirm historical results remain stored in SQLite.
- [ ] Record cleanup/final user-chosen configuration state.

### Live Evidence Recording Template (fill during human run)

| Field | herdr Live Run | hc / Herdr app Live Run |
|---|---|---|
| `build_revision` | _pending_ | _pending_ |
| DeepSeek Desktop version | `0.3.0-rc.1` (to re-confirm) | `0.3.0-rc.1` (to re-confirm) |
| Host version | _pending_ | _pending_ |
| `daemon_id` | _pending_ | _pending_ |
| Observed launcher PID chain | _pending_ | _pending_ |
| Unique marker / nonce | _pending_ | _pending_ |
| `ask_id` | _pending_ | _pending_ |
| Target instance (`host/session/name@pane`) | _pending_ | _pending_ |
| First reply observed location | _pending_ | _pending_ |
| Independent `get_result` re-query location | _pending_ | _pending_ |
| Redacted reply digest / hash | _pending_ | _pending_ |
| Elapsed time | _pending_ | _pending_ |
| Evidence source | `REAL DESKTOP` (pending) | `REAL DESKTOP` (pending) |
| Cleanup result | _pending_ | _pending_ |
