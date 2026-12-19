# Issue #49 · macOS arm64 Standalone Release Bundle, `launchd` Service Integration & 4-Desktop Setup Verification Report

> **Scope**: Deliver Phase 3 macOS arm64 (`macos-arm64`) standalone release bundle packaging & CI verification, real macOS `launchd` user LaunchAgent service integration (`com.patmat.daemon.plist` + injectable `launchctl` adapter), selective 4-desktop-client authentication & configuration wiring (`Antigravity`, `Codex`, `Claude`, `DeepSeek Harness`), and end-to-end verification against an actually built and installed macOS arm64 bundle in an isolated sandbox (Decisions Q5, Q7, Q22–Q25, Q28–Q32; ADRs 0004, 0005, 0008, 0009; parent `#3`).
> **Date**: `2026-12-18` (UTC)
> **Host Toolchain Observed**:
> - OS / Arch: `macOS 27.3` (`26C62`), `Darwin 27.3.0`, Apple Silicon `arm64`
> - Rust: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1 (5f94df478 2026-08-27)`
> - Shell / Lint: `GNU bash 3.2.57(1)-release (arm64-apple-darwin26)`, `ShellCheck 0.12.0`, `/usr/bin/plutil`
> **Safety & Redaction**: Zero real user state (`~/Library/LaunchAgents`, `~/.config`, real Desktop configs, or host `launchctl gui/<uid>`) was modified during verification. Zero credentials, API keys, tokens, or paid live LLM calls were used or recorded.

---

## 1. Evidence Layer Summary (Strict Separation — Zero Substitution)

| Verification Layer | Status | Scope Covered | Explicit Non-Substitution Boundary |
| --- | --- | --- | --- |
| **(a) Build / CI / Static Verification** | **PASS** | Production `--release` `macos-arm64` bundle packaging (`scripts/package-macos-arm64.sh`), `SHA256SUMS` (`shasum -a 256 -c`), Mach-O `arm64` (`lipo -archs` + `file`), 6-point `--verify-bundle`, Apple XML plist validation (`/usr/bin/plutil -lint`), `.github/workflows/release-macos-arm64.yml`, `/bin/bash -n`, `shellcheck -x -S warning`, `rustfmt --check` on added modules, and workspace `cargo clippy -- -D warnings` (both `--all-features` and default features). | Local Apple Silicon execution mirrors `.github/workflows/release-macos-arm64.yml`; actual GitHub Actions runner execution and GitHub Releases HTTPS hosting happen upon push/tag/PR. |
| **(b) Offline / Unit / Sandbox Verification** | **PASS** | `service_macos::tests` (3/3), `install::desktop_setup::tests` (2/2), `install_preview_protect_integration`, `inflight_recovery_offline_uninstall_integration`, `desktop_{antigravity,claude,codex,deepseek}`, `management_integration`, and full `/bin/bash tests/run.sh`. | Injectable `LaunchctlRunner` seam, structural origin proofs, and deterministic mock hosts verify invariants offline without mutating host OS state. |
| **(c) Real Built macOS arm64 Bundle Execution in Isolated Sandbox** | **PASS** | (1) Unpacked production `--release` bundle read-only smoke checks (`--version`, `--verify-bundle`, `manage desktop-plan --home <tmp> --applications-dir <tmp>`, `install.sh --dry-run`); (2) Native Mach-O `arm64` `test-support` bundle packaged via `scripts/package-macos-arm64.sh` and installed via `install.sh` (`PATMAT_RELEASE_BASE_URL=file://...`, `PATMAT_BIN=""`) executed end-to-end through `$PATMAT_HOME/scripts/patmat` -> `$PATMAT_HOME/bin/patmat-rs` across `tests/test_macos_arm64_release.sh` (2/2) and `crates/patmat/tests/macos_arm64_release_integration.rs` (4/4). | Production `--release` `RuntimePaths::resolve()` intentionally ignores `HOME`/`PATMAT_STATE_DIR`/`PATMAT_SOCKET` for security (binds to `getpwuid`), so full mutating sandbox E2E uses the identical packaging/installer pipeline with a native Mach-O `arm64` `test-support` binary. |
| **(d) Real OS Account / VM / GUI / Desktop App Acceptance (`#52`)** | **NOT RUN / DEFERRED (HONEST GAP)** | Real isolated macOS OS user account or clean macOS arm64 VM GUI logout/login `launchd` reload, real interactive Touch ID / password `LocalAuthentication` GUI sheet, real Apple-signed installed Desktop `.app` UI clicks, and live paid LLM / live host verification. | **Temporary `HOME`, `PATMAT_TEST_MODE=1`, `PATMAT_LAUNCHCTL_BIN`, `PATMAT_LOGIN_SESSION_ID`, mock `.app` bundles, and synthetic `VerifiedChain` fixtures CANNOT substitute for a real isolated macOS OS user account/VM or live GUI clicks.** |

---

## 2. Layer (a): Build, Packaging, CI & Static Verification

### 2.1 Production `--release` macOS arm64 Bundle Artifact (Local Apple Silicon Verification)
Executed `./scripts/package-macos-arm64.sh --output-dir <tmp>/dist --json` (compiling `cargo build --locked --release --package patmat --bin patmat-rs` without `test-support`):

- **Archive**: `patmat-0.1.0-macos-arm64.tar.gz` (`7,007,871` bytes)
- **Checksum (`SHA256SUMS`)**:
  - `71700a6e2a01b39501011c07b9c0dd235c9022b34ee33cdc87b43d51abbf9d5b  patmat-0.1.0-macos-arm64.tar.gz`
  - Verified independently via `shasum -a 256 -c SHA256SUMS` -> `patmat-0.1.0-macos-arm64.tar.gz: OK`
- **Archive layout (`tar -tzf`)**: exactly 6 clean relative files, ZERO symlinks, ZERO `._*` AppleDouble entries (`COPYFILE_DISABLE=1` + `xattr -cr`):
  1. `bundle-manifest.json` (`0644`)
  2. `scripts/patmat` (`0755`)
  3. `bin/patmat-rs` (`0755`)
  4. `SKILL.md` (`0644`)
  5. `mods/patmat/main.js` (`0644`)
  6. `mods/patmat/mod.json` (`0644`)
- **Mach-O architecture**:
  - `lipo -archs <unpacked>/bin/patmat-rs` -> `arm64`
  - `file <unpacked>/bin/patmat-rs` -> `Mach-O 64-bit executable arm64`
- **6-point Rust verification (`patmat-rs install --verify-bundle --target macos-arm64 --expected-version 0.1.0 --archive ... --checksums ... --json`)**:
  - `version`: `ok: true`
  - `architecture`: `ok: true`
  - `launcher`: `ok: true`
  - `manifest`: `ok: true`
  - `permissions`: `ok: true`
  - `integrity`: `ok: true`
- **Dedicated CI workflow**: `.github/workflows/release-macos-arm64.yml` (runs on Apple Silicon `macos-latest`, enforces `uname -s == Darwin && uname -m == arm64`, shellcheck/syntax lint, `--release` build, `scripts/package-macos-arm64.sh`, `shasum -a 256 -c`, `lipo -archs`, 6-point `--verify-bundle`, unpacked launcher read-only smoke checks, `cargo clippy`, `/bin/bash tests/run.sh`, and uploads `dist/macos-arm64/`).

### 2.2 Static & Lint Gates
- `/bin/bash -n scripts/package-macos-arm64.sh install.sh scripts/patmat tests/test_macos_arm64_release.sh`: **PASS**
- `shellcheck -x -S warning scripts/package-macos-arm64.sh install.sh scripts/patmat tests/test_macos_arm64_release.sh`: **PASS** (0 warnings)
- `/usr/bin/plutil -lint <generated com.patmat.daemon.plist>`: **PASS** (verified on both `RunAtLoad=true` and `RunAtLoad=false` plists)
- `rustfmt --edition 2024 --check crates/patmat/src/service_macos.rs crates/patmat/src/install/desktop_setup.rs crates/patmat/tests/macos_arm64_release_integration.rs`: **PASS**
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: **PASS** (0 warnings, post-merge with `#50` `f13d9077815a523504341af5b0d574c419e7866d`)
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: **PASS** (0 warnings, post-merge with `#50` `f13d9077815a523504341af5b0d574c419e7866d`)

---

## 3. Layer (b): Offline / Unit / Sandbox Verification

- **`crates/patmat/src/service_macos.rs` (`service_macos::tests`, 3/3 PASS)**:
  - Apple XML 1.0 plist generation with XML escaping, `Label=com.patmat.daemon`, `ProgramArguments=[<exe>, "daemon", "run", "--login-autostart"]`, `RunAtLoad`, `KeepAlive = { SuccessfulExit = false }` (strictly rejecting `KeepAlive = true`), `ProcessType=Background`, `LimitLoadToSessionType=Aqua`.
  - Real `/usr/bin/plutil -lint` validation.
  - Injectable `LaunchctlRunner` seam (`MockRunner` in unit tests; `SandboxLaunchctlRunner` rejecting `/bin/launchctl` in test mode; `SystemLaunchctlRunner` strictly guarded against `cfg!(test)`, `PATMAT_TEST_MODE=1`, and non-`getpwuid` `~/Library/LaunchAgents`).
  - Full lifecycle operations: install/register (`bootout` + `enable` + `bootstrap`), `--no-login-autostart` (`bootout` + `disable`), uninstall (`bootout`), `inspect_loaded_status` (`print`), `start_service` (`kickstart`), `stop_service`, `restart_service`.
- **`crates/patmat/src/install/desktop_setup.rs` (`install::desktop_setup::tests`, 2/2 PASS)**:
  - Structural ordinary-CLI isolation proof through `evaluate_origin_with_invariants`: proves standalone `agy` CLI, app-spawned `agy` CLI, standalone `codex` CLI, and non-`app-server`/single-hop bundled `codex` CLI all fail closed with `ErrorCode::AuthDenied`.
  - Verifies DeepSeek Harness Desktop has zero installer-managed config path (`None`) and Codex Desktop detects `ChatGPT.app`.
- **Full workspace regression suite (`/bin/bash tests/run.sh`)**: **PASS** (`ALL TESTS PASSED.`, exit 0, post-merge with `#50` `f13d9077815a523504341af5b0d574c419e7866d` — includes all Rust unit & integration suites for both default and `--all-features`, `macos_arm64_release_integration` 4/4, `linux_platform_integration` 4/4, `test_install_sh.sh` 6/6, and `test_macos_arm64_release.sh` 2/2)

---

## 4. Layer (c): Real Built macOS arm64 Release Bundle Execution in Isolated Sandbox

### 4.1 Production `--release` Unpacked Bundle (Strictly Read-Only Checks, `PATMAT_BIN=""`)
- `PATMAT_BIN="" <unpacked>/scripts/patmat --version` -> `patmat 0.1.0`
- `PATMAT_BIN="" <unpacked>/scripts/patmat manage desktop-plan --home <tmp> --applications-dir <tmp> --json` -> `ok: true`, all 4 clients (`antigravity-desktop`, `codex-desktop`, `deepseek-desktop`, `claude-desktop`), `all_incomplete: true`, zero credentials
- `HOME=<tmp> PATMAT_HOME=<tmp>/would-install ./install.sh --dry-run --json` -> `install_method: "release"`, `target: "macos-arm64"`, 6 pre-swap verification checks, zero writes

### 4.2 Installed Mach-O `arm64` Bundle End-to-End (`scripts/package-macos-arm64.sh` -> `install.sh` -> `$PATMAT_HOME/scripts/patmat` -> `$PATMAT_HOME/bin/patmat-rs`, `PATMAT_BIN=""`)

1. **`tests/test_macos_arm64_release.sh` (2/2 PASS)**:
   - `package_macos_arm64_bundle_layout_checksum_and_verify`: real `scripts/package-macos-arm64.sh` packaging, `shasum -a 256 -c`, clean tar entries (zero `._*`/symlinks), `lipo -archs` (`arm64`), exact `0755`/`0644` modes, 6-point `--verify-bundle`, unpacked launcher `--version`, `install --dry-run --json` (`release_bundle`), and `manage desktop-plan --json`.
   - `install_sh_macos_arm64_prebuilt_launchd_upgrade_and_source_fallback`: default prebuilt install via `install.sh` (`file://`), LaunchAgent plist + `/usr/bin/plutil -lint` + sandbox `launchctl`, passive `daemon status` & `doctor --no-start` (zero wake), `--no-login-autostart`, v1 -> v2 bundle upgrade preserving `config.toml`, tampered `SHA256SUMS` failure protection preserving v2 install, and `--from-source --dry-run` with `PATMAT_REF`.
2. **`crates/patmat/tests/macos_arm64_release_integration.rs` (4/4 PASS)**:
   - **`ac1_macos_arm64_bundle_launchd_login_autostart_manual_stop_single_instance_and_upgrade_handoff`**:
     - Real packaged bundle v1 installed via `install.sh`, plist `/usr/bin/plutil -lint`, sandbox `launchctl` (`enable`/`bootstrap`/`disable`), `--no-login-autostart`, executing exact plist `ProgramArguments` (`daemon run --login-autostart`), manual `daemon stop` exit code `0` + same-`PATMAT_LOGIN_SESSION_ID` non-relaunch suppression, passive `daemon status` & `doctor --no-start` zero-wake checks, re-login auto-start on new `PATMAT_LOGIN_SESSION_ID`, 6 concurrent wake callers converging to 1 `daemon_id` & 1 `pid`, and v1 -> v2 upgrade + `daemon restart` single-instance handoff.
   - **`ac2_four_desktop_clients_selective_auth_isolation_and_config_protection`**:
     - All 4 desktop clients (`claude-desktop`, `antigravity-desktop`, `codex-desktop`, `deepseek-desktop`) with symlinked configs, comments, and unrelated MCP servers/keys.
     - Auth cancel negative (`deny` -> `pending_auth`, zero credentials, untouched config).
     - `claude-desktop`: backup-then-merge dedicated JSON config preserving symlink & unrelated keys/servers; zero credentials.
     - `antigravity-desktop` & `codex-desktop`: blocked (`blocked_needs_isolation_proof`, untouched config) when isolation proof fails/unproven; after real structural + live ordinary-CLI non-escalation probe passes (`tools/list == []`, `list_agents -> auth_denied`), backs up and merges `patmat-manage` preserving symlinks, comments, unrelated tables, and `[mcp_servers.patmat]`; zero credentials.
     - `deepseek-desktop`: private pairing + in-app Connectors guidance only (`guided_in_app`), `~/.dsh/profiles/desktop/cordis.patch.yml` byte-for-byte untouched.
     - Pending-until-verified invariant: all 4 report `complete: false` in `manage desktop-plan --json` before live connection; connecting verified `claude-desktop` via installed bundle transitions ONLY `claude-desktop` to `complete: true`.
   - **`ac3_installed_bundle_all_13_management_cli_ops_session_legacy_upgrade_and_ambiguous_origin`**:
     - `--yes` rejection (exit 2) and per-op auth cancel negative (`auth_denied`, exit 9, zero deliveries).
     - ALL 13 explicit management CLI operations executed via installed `$PATMAT_HOME/scripts/patmat manage ...`: `who` (`list_agents`), `start` (`start_agent`), `rename` (`rename_agent`), `send` (`send_message`), `ask` (`ask_agent`), `result` (`get_result`), `tasks` (`list_tasks`), `peek` (`peek_agent`), `answer` (`answer_dialog`), `cancel` (`cancel_task` — both queued success & already-started `cannot_cancel` negative), `interrupt` (`interrupt_agent`), `resolve-delivery` (`resolve_delivery` on real `delivery_unknown`), and `close` (`close_agent` — both busy impact preview + `--force --confirm-snapshot` and safe idle close).
     - Continuous CLI management session via real macOS PTY (`libc::openpty`): `manage session start`, authenticated ops without re-prompting while per-op auth policy is `deny`, `session status`, non-inheritance from separate process (`auth_denied`), and `session stop`.
     - Legacy 3-tool default pairing (`claude-desktop` & `deepseek-desktop`), per-client `manage upgrade claude-desktop` (13 tools vs `deepseek-desktop` remaining at 3 tools), and ambiguous-origin `deepseek-desktop` independent local confirmation on sensitive Phase 3 op (`deny` -> `auth_denied` + 0 deliveries; `approve` -> succeeds).
   - **`ac4_upgrade_preservation_uninstall_pause_wait_proceed_reinstall_zero_old_delivery_and_purge`**:
     - v1 -> v2 upgrade preserving `config.toml`, custom presets, long-term card (`card --remember`), and ask/reply history.
     - Simultaneous `running`, `queued`, and `delivery_unknown` active work: `uninstall --dry-run` & default `uninstall` list all 3 with zero body leak and pause by default without removing plist/symlinks.
     - `uninstall --wait --wait-timeout 5` settles and removes plist/symlinks/managed desktop entry while preserving unrelated desktop entries and personal data.
     - `uninstall --continue-with-active-work` calls sandbox `launchctl bootout`, removes plist, preserves personal data, and arms `queue-resume-gate.json`.
     - Reinstall via `install.sh` + `--login-autostart` delivers ZERO old-queue items before confirmation; `daemon resume-queue --dry-run` keeps zero delivery; `daemon resume-queue --confirm` delivers only the confirmed-unsent queued item while keeping `delivery_unknown` isolated for `manage resolve-delivery`.
     - `--purge-data` fails closed while daemon is running and removes `~/.config/patmat` + `~/.local/state/patmat` cleanly after `daemon stop`.

---

## 5. Layer (d): Honest External / Environment Gaps (Explicitly Handed Off to `#52` / `#53`)

> [!IMPORTANT]
> **Explicit Non-Substitution Disclosure**:
> Temporary `HOME`, `PATMAT_TEST_MODE=1`, `PATMAT_LAUNCHCTL_BIN`, `PATMAT_LOGIN_SESSION_ID`, mock `.app` bundles, and `test_auth_policy.json` are deterministic sandbox mechanisms used to protect the host machine and avoid mutating real user state. **They DO NOT substitute for a real isolated macOS OS user account or clean macOS arm64 VM.**

1. **Real Isolated macOS OS User Account / macOS arm64 VM Login-Session `launchd` Reload**:
   - Real Apple `launchd` loading `~/Library/LaunchAgents/com.patmat.daemon.plist` into a fresh OS user's `gui/<uid>` Aqua session across a real macOS GUI logout/login (verifying `RunAtLoad`, `KeepAlive.SuccessfulExit=false` after manual `patmat daemon stop`, and re-login auto-start without `PATMAT_TEST_MODE=1`) was NOT executed on the host user's live session (forbidden to avoid touching real `~/Library/LaunchAgents` and real `launchd`). Required in `#52` inside a dedicated OS user account or clean macOS arm64 VM.
2. **Live macOS Touch ID / Password GUI Modal (`LocalAuthentication`)**:
   - Interactive approval, cancel, and timeout against the real macOS `LocalAuthentication` GUI sheet (`patmat_la_authenticate`) was NOT executed in automated headless runs (sandbox tests used `test_auth_policy.json` / `test_sensitive_auth_policy.json`). Required in `#52`.
3. **Real Installed Apple-Signed Desktop App Bundles & UI Clicks**:
   - Live pairing against real Apple-signed `/Applications/{Antigravity,ChatGPT,Claude,DeepSeek Harness}.app` via macOS `Security.framework` (`SecCodeCheckValidity`), opening each real desktop app's MCP/Connectors UI (including DeepSeek Harness in-app Connectors UI), clicking/triggering `list_agents` and management tools from the real desktop app UI, and confirming `patmat manage desktop-plan` transitions live to `verified` are deferred to `#52`.
4. **Live GitHub Actions `macos-latest` Run & Remote HTTPS GitHub Releases Download**:
   - `.github/workflows/release-macos-arm64.yml` and `install.sh` HTTPS release fetch were verified locally using Apple Silicon packaging and `file://` local release fixtures; live GitHub Actions workflow execution and remote `curl -fsSL ... | bash` against published GitHub Release assets occur after push/tag release.
5. **Live Paid LLM & Real `herdr` / Herdr App (`hc`) End-to-End Acceptance**:
   - Live paid agent turns and real host sessions remain excluded from automated `#49` runs and are tracked in `#52` / `#53`.
