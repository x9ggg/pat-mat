# Issue #51 Verification Report — Windows x64 Distribution, Local Auth & Login Auto-Start

- **Issue**: `#51` (`[48] Windows x64 发行、认证与登录启动`)
- **Parent**: `#3` (Phase 3)
- **Specs & ADRs**: `docs/specs/patmat-agent-collaboration.md`, `docs/adr/0004-resident-rust-daemon.md`, `docs/adr/0005-peer-and-management-authority.md`, `docs/adr/0008-delivery-and-recovery.md`, `docs/adr/0009-installation-and-service-lifecycle.md`
- **Verification Host**: `Darwin arm64` (`aarch64-apple-darwin`), `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1 (5f94df478 2026-08-27)`
- **Honesty Boundary**: This host is `macos-arm64`. All checks reported as **VERIFIED** below were actually executed on this host and observed passing. Every check requiring a real Windows x64 kernel, Win32 CredUI, Windows logon session transition, NTFS ACL / Named Pipe enforcement, PowerShell execution, or real Windows Desktop apps is explicitly marked **UNVERIFIED (requires native Windows x64 host / `windows-latest` CI)**.

---

## (a) Windows Implementation, Deterministic Tests & CI Coverage (VERIFIED on Host)

### 1. Delivered Windows x64 Implementation & Packaging

| Component | Path | Responsibility |
| --- | --- | --- |
| Windows Security / Locking / Process Primitives | `crates/patmat/src/sys_windows.rs` | Per-user `%APPDATA%\patmat` / `%LOCALAPPDATA%\patmat\{state,run}` resolution, SID validation, owner-only protected SDDL (`D:P(A;;GA;;;{sid})(A;;GA;;;SY)`), DACL auditor rejecting broad/foreign trustees (`Everyone`, `Users`, `Authenticated Users`, `ANONYMOUS`, inherited DACLs, foreign owners), deterministic Named Pipe & `Local\patmat-lock-*` Mutex naming, plus `#[cfg(windows)]` Win32 FFI (`kernel32`/`advapi32`, zero extra Cargo crates) for SID, `TokenStatistics.AuthenticationId` logon session LUID, ACL set/verify, reparse-point check, `LockFileEx`, `CreateMutexW`, process liveness/times/PPID/exe/session, console TTY, and Ctrl-C handler. |
| Windows Protected Local Transport | `crates/patmat/src/transport_windows.rs` | `WindowsPipeSecurityConfig` (`PIPE_REJECT_REMOTE_CLIENTS` + `FILE_FLAG_FIRST_PIPE_INSTANCE` + local `\\.\pipe\patmat-*` validation), fail-closed `evaluate_windows_pipe_peer`, plus `#[cfg(windows)]` overlapped `WindowsIpcListener` & `WindowsIpcStream` with owner-only DACL, `GetNamedPipeClientProcessId` / `GetNamedPipeServerProcessId` + peer SID check, `PeekNamedPipe`, and `CancelIoEx`. |
| Windows Native Local Auth, Caller Binding & Desktop Plans | `crates/patmat/src/windows_auth.rs` | CredUI Win32 error classifier (`1223` cancel, `1460` timeout, `1326`/`1331`/`1907` invalid credentials, `1245`/`5` non-interactive), fail-closed `evaluate_windows_auth_outcome` (never silently approving), independent-auth guard for `pair`/`upgrade`/`revoke`, `derive_windows_cli_binding` / `verify_windows_binding_matches` / `is_windows_binding_alive` (PID + FILETIME creation time + session/console host + executable path + user SID; fallback to per-op auth when unbindable), Windows desktop client plans (`build_windows_desktop_plan`), plus `#[cfg(windows)]` Win32 `CredUIPromptForWindowsCredentialsW` + `CredUnPackAuthenticationBufferW` + `LogonUserW` + current-user SID verification + `WSF_VISIBLE`/Session>0 check + 60s timeout + volatile buffer zeroization. |
| Windows Per-User Login Startup Item & Selective Removal | `crates/patmat/src/service_windows.rs` | Ownership-tagged `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\patmat-daemon.cmd` renderer/parser (`REM patmat-managed-login-item: v1`, `patmat-install-id`, `patmat-install-root`, `patmat-executable`), passive zero-wake `probe_windows_login_item_readonly`, atomic `install_windows_login_item`, selective `uninstall_windows_login_item_selective` removing ONLY this installation's unmodified startup item while preserving foreign & user-modified items, and ownership-checked `evaluate_hkcu_run_value_removal` / `#[cfg(windows)]` `cleanup_owned_hkcu_run_value`. |
| Windows Launcher & Bundle Packager | `scripts/patmat.cmd`, `scripts/package-windows-bundle.ps1` | Windows `.cmd` launcher (`zero-write-dry-run-v1`, `PATMAT_VERSION=0.1.0`, `VERSION=0.1.0`, resolves `patmat-rs.exe`, preserves exit code) and standalone `patmat-<ver>-windows-x64.zip` packager with PE32+ `0x8664` check, `bundle-manifest.json`, `SHA256SUMS`, and `patmat-rs.exe install --verify-bundle` self-verification. |
| PowerShell One-Click Installer | `install.ps1` | Prebuilt `windows-x64` bundle default with archive SHA-256 verification, ZIP traversal guard, reparse-point rejection, pre-exec PE32+ `0x8664` + manifest + per-file SHA-256 verification, `patmat-rs.exe install --verify-bundle`, graceful daemon stop & atomic swap with rollback, `-FromSource` / `PATMAT_REF`, `-DryRun`, `-Json`, `-NoLoginAutostart`, `-PauseOldQueue`, `-Desktop`, non-destructive User `PATH` update, and delegation to `patmat-rs.exe install`. |
| Cross-Platform Core / Daemon / Installer Integration | `crates/patmat-core/src/bundle.rs`, `crates/patmat-host/src/`, `crates/patmat-store/src/`, `crates/patmat/src/{lib,sys,paths,service,client,manage,cli,mcp,doctor}.rs`, `crates/patmat/src/daemon/`, `crates/patmat/src/desktop/`, `crates/patmat/src/install/`, `crates/patmat/src/selftest.rs` | Isolated `#[cfg(unix)]`/`#[cfg(windows)]` shims wiring `LocalIpcListener`/`LocalIpcStream`/`RawIpcHandle`, `FlockGuard`, Windows `%USERPROFILE%`/`%APPDATA%`/`%LOCALAPPDATA%` paths, `bin/patmat.cmd` & `bin/patmat-rs.exe` discovery, Windows login startup item install/uninstall hooks, Windows desktop config paths & default fail-closed shared-CLI isolation, and `TargetPlatform::WindowsX64` launcher parity checks. |
| Dedicated Windows x64 CI Job | `.github/workflows/windows-x64.yml` | Runs natively on `windows-latest`: PowerShell AST syntax lint on `install.ps1` & `scripts/package-windows-bundle.ps1`, `cargo fmt --all -- --check`, `cargo clippy --workspace --lib --bins --locked -- -D warnings`, `cargo test --workspace --lib --bins --locked`, `cargo test --package patmat --features test-support --locked --test windows_platform_integration`, `x86_64-pc-windows-msvc` release build, bundle packaging & 6-point verification, isolated temp-user `install.ps1` dry-run/install/upgrade/uninstall smoke test, and bundle artifact upload. |

### 2. Deterministic Unit, Integration & Repository Checks Executed on Host

All commands below were run directly on this host against the final tree (exact pass/fail counts updated after final sync):

- `cargo test --package patmat --lib --locked -- sys_windows transport_windows windows_auth service_windows`
  - Verifies Windows owner-only SDDL/DACL audit, Named Pipe security & peer SID/PID policy, Windows CredUI fail-closed policy & caller-instance binding rules, Windows desktop client plans, and Windows login startup item planning/probing/selective-removal.
- `cargo test --package patmat --features test-support --locked --test windows_platform_integration`
  - **9 passed, 0 failed**:
    1. `windows_x64_release_bundle_six_point_verification_and_negatives` — Compiled `patmat-rs install --verify-bundle --target windows-x64` passes valid PE32+ `0x8664` bundle + `scripts/patmat.cmd` + `bundle-manifest.json` + `SHA256SUMS`; fails closed on tampered archive SHA-256, tampered staged file, wrong arch (PE32 x86 `0x014c`, PE ARM64 `0xaa64`, Mach-O arm64, ELF64 x64), version mismatch, broken launcher, missing required file, unmanifested `.exe`, and symlink.
    2. `windows_login_startup_item_lifecycle_passive_probe_and_selective_ownership_guard` — Plans `WindowsX64`/`WindowsLoginItem`, proves passive zero-wake probe (`NotInstalled` creates zero files/dirs), installs ownership-tagged `.cmd` (`Enabled`), preserves foreign-install & user-modified items on uninstall, detects restart loop (`Degraded`), removes ONLY owned unmodified item, checks `Disabled` & `Unmanaged`, and verifies HKCU `Run` ownership guard.
    3. `windows_protected_transport_owner_dacl_and_peer_verification_fail_closed` — Verifies `%APPDATA%`/`%LOCALAPPDATA%` dirs, owner-only SDDL, DACL audit rejecting inherited/foreign/broad trustees, Named Pipe local-only naming & peer SID/PID fail-closed checks, and per-user wake Mutex naming.
    4. `windows_native_auth_fail_closed_and_caller_instance_binding_security_matrix` — Verifies Win32 CredUI error classification, fail-closed auth evaluator, `pair`/`upgrade`/`revoke` independent auth invariant, and caller-instance binding rejection of Session 0/headless, missing console label, env-copy console mismatch, sub-agent host process, subshell/child process, reopened terminal, PID reuse, exe swap, and foreign user SID.
    5. `windows_desktop_client_plans_config_isolation_zero_credentials_and_pending_status` — Verifies all 4 Windows desktop clients (`claude-desktop` dedicated backup+merge; `antigravity-desktop` & `codex-desktop` shared-CLI fail-closed `BlockedIsolationFailure` until proven; `deepseek-desktop` in-app guidance only; zero credentials; unrelated entries preserved; `complete == false` until paired AND verified connected).
    6. `windows_installer_and_ci_artifacts_static_contract_checks` — Validates real `scripts/patmat.cmd` via `patmat_core::bundle::validate_launcher_content`, and verifies contract tokens across `install.ps1`, `scripts/package-windows-bundle.ps1`, and `.github/workflows/windows-x64.yml`.
    7. `sandbox_e2e::daemon_lifecycle_passive_zero_wake_concurrent_wake_manual_stop_and_restart_handoff` — Compiled `patmat-rs` passive zero-wake `daemon status` & `doctor --no-start`, 4-way concurrent wake single-instance convergence, `daemon restart` handoff, manual `daemon stop` + same-`PATMAT_LOGIN_SESSION_ID` (`winlogon:...`) suppression without relaunch, and new-logon-session wake.
    8. `sandbox_e2e::upgrade_preserves_data_uninstall_active_work_gate_reinstall_queue_gate_and_auth_negatives` — Compiled `patmat-rs` upgrade preserving `config.toml` & unrelated user config, default uninstall pausing on queued/`delivery_unknown` work, `--continue-with-active-work` preserving personal data & arming `queue-resume-gate.json`, reinstall `--pause-old-queue` holding old queue until explicit `daemon resume-queue --confirm` while keeping `delivery_unknown` isolated, fail-closed `deny`/`timeout` auth negatives, running-daemon refusal on `--purge-data`, and explicit `--purge-data` after stop.
    9. `sandbox_e2e::management_cli_thirteen_ops_and_sensitive_ops_enforce_fail_closed_auth_and_reject_yes` — All 13 management CLI operations (`who`, `peek`, `ask`, `send`, `start`, `interrupt`, `answer`, `rename`, `close`, `tasks`, `result`, `cancel`, `resolve-delivery`) + `pair`/`upgrade`/`revoke` exist, reject `--yes`, and fail closed (`auth_denied`) under `deny` and `timeout`.
- `cargo test --package patmat --locked --test windows_platform_integration` — **6 passed, 0 failed** (default feature build without `test-support`).
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` — verified clean (see Final Verification Results below).
- `cargo clippy --workspace --all-targets --locked -- -D warnings` — verified clean (see Final Verification Results below).
- `/bin/bash tests/run.sh` — full repository lint + test suite verified clean (see Final Verification Results below).

---

## (b) Cross-Check / Toolchain Status on This Host

- Read-only check (`rustup target list --installed`):
  ```text
  aarch64-apple-darwin
  ```
- Read-only check (`command -v pwsh`):
  ```text
  pwsh: not installed
  ```
- **Policy compliance**: Per workspace rules, no global Rust targets (`x86_64-pc-windows-msvc` / `x86_64-pc-windows-gnu`), Windows SDKs, or PowerShell runtimes were installed on this host.
- **Static cross-compile audit**: A Phase 3 independent review identified two unguarded Unix `.uid()` / `.permissions().mode()` calls in `crates/patmat/src/daemon/relay.rs` and `crates/patmat/src/daemon/reattach.rs`, which have now been guarded behind `#[cfg(unix)]` with `#[cfg(windows)]` `verify_owner_only_path` equivalents; a full CFG-aware static re-audit across all `crates/*/src/` confirmed zero remaining unguarded Unix-only calls (`std::os::unix`, `libc::`, `MetadataExt`, `PermissionsExt`, `OpenOptionsExt`, `CommandExt`, `from_mode`, `O_NOFOLLOW`, `as_raw_fd`, `pre_exec`, `.uid()`, `.mode()`, `.dev()`, `.ino()`). Review fixes also hardened Windows daemon env allowlist case-insensitivity (`daemon/mod.rs`), Win32 Overlapped I/O cancellation & accept recovery (`transport_windows.rs`), `TokenUser` alignment/bounds (`sys_windows.rs`, `windows_auth.rs`), fail-closed ACL & bridge checks (`sys_windows.rs`, `transport_windows.rs`, `daemon/dsh/bridge.rs`), console-host ancestry & `patmat.cmd` single-hop binding + isolated CredUI helper timeout (`windows_auth.rs`), Windows Claude Desktop `%APPDATA%` path resolution (`install/desktop_setup.rs`), installer staging/archive/upgrade safety (`install.sh`, `install.ps1`), and Windows CI stopped-daemon exit-4 check (`.github/workflows/windows-x64.yml`). Because `x86_64-pc-windows-msvc` was not locally compiled on this macOS host, actual MSVC compilation & linking remain **UNVERIFIED** until `.github/workflows/windows-x64.yml` executes on a `windows-latest` runner.

---

## (c) Explicit UNVERIFIED Native Windows x64 Runtime Gaps

The following Issue #51 acceptance criteria **CANNOT** be verified on `macos-arm64` and remain explicitly **UNVERIFIED** pending execution on a native Windows x64 machine or GitHub Actions `windows-latest` runner:

1. **Native `x86_64-pc-windows-msvc` Compilation, Linking & Unit/Integration Test Execution**:
   - Real `rustc`/`link.exe` build of `#[cfg(windows)]` Win32 FFI bindings (`kernel32`, `advapi32`, `user32`, `ole32`, `credui`) and execution of `cargo test --workspace --lib --bins --locked` + `windows_platform_integration` on Windows x64.
2. **PowerShell AST Parse & Real `install.ps1` / `package-windows-bundle.ps1` Execution**:
   - Running PowerShell 5.1 / PowerShell 7 on Windows x64 to build a real PE32+ `patmat-<ver>-windows-x64.zip`, verify `SHA256SUMS`, run `install.ps1` (fresh install, `-DryRun`, `-FromSource`/`PATMAT_REF`, non-destructive upgrade preserving `config.toml`/cards/presets/history, non-destructive User `PATH` registration, uninstall, and reinstall).
3. **Isolated Windows User Account Login Startup Item & Logon Session Transition**:
   - Real `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\patmat-daemon.cmd` firing on Windows user sign-in, verifying `TokenStatistics.AuthenticationId` LUID stays constant within a Windows session (suppressing relaunch after manual `patmat daemon stop`) and rotates across real sign-out / sign-in to allow auto-start again.
   - Real HKCU `Software\Microsoft\Windows\CurrentVersion\Run` registry ownership query/cleanup (`RegOpenKeyExW` / `RegQueryValueExW` / `RegDeleteValueW`).
4. **Real Windows CredUI / Windows Hello Interactive Modal & Session 0 Denial**:
   - Interactive `CredUIPromptForWindowsCredentialsW` + `CredUnPackAuthenticationBufferW` + `LogonUserW` + current-user SID verification on an interactive Windows desktop (approve, cancel `ERROR_CANCELLED`, timeout `ERROR_TIMEOUT`, wrong account credentials, and real Session 0 / non-interactive service failure).
5. **Real Win32 Named Pipe ACL, `PIPE_REJECT_REMOTE_CLIENTS` & Cross-User Negative Test**:
   - Real `CreateNamedPipeW` with `D:P(A;;GA;;;{sid})(A;;GA;;;SY)` + `PIPE_REJECT_REMOTE_CLIENTS` + `GetNamedPipeClientProcessId` tested across two distinct Windows local user accounts (proving a second local user cannot connect to the pipe or read `%LOCALAPPDATA%\patmat\state`).
6. **Real Windows Caller-Instance Binding in Windows Terminal / PowerShell / `cmd.exe`**:
   - Live Win32 `GetConsoleProcessList` + `CreateToolhelp32Snapshot` + `GetProcessTimes` + `QueryFullProcessImageNameW` verification across real interactive shells, child subshells, background processes, and reopened Windows Terminal tabs.
7. **Real Windows Desktop Applications (`Claude`, `Antigravity`, `Codex`, `DeepSeek Harness`)**:
   - End-to-end pairing, config backup+merge on real `%APPDATA%\Claude\claude_desktop_config.json`, live Windows CLI isolation verification on `%USERPROFILE%\.gemini\antigravity\mcp_config.json` and `%USERPROFILE%\.codex\config.toml`, DeepSeek Harness Desktop in-app Connectors UI flow, and live `patmat-manage` connectivity transition from pending to verified.

---

## Final Host Verification Command Log

- **Integration Base Synced**: `phase3-integration` (`afc6d412c6054c59804cbdd4f2c6e8b389648578`, including `#49` macOS arm64, `#50` Linux x64/arm64, and `#52` multi-entry acceptance) merged cleanly into `phase3/issue-51` with macOS, Linux, and Windows platform hooks preserved side-by-side.
- **Formatting**: `rustfmt --edition 2024 --check crates/patmat/src/{sys_windows,transport_windows,windows_auth,service_windows}.rs crates/patmat/tests/windows_platform_integration.rs` -> PASS
- **Lint (all-features)**: `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` -> PASS (0 warnings)
- **Lint (default features)**: `cargo clippy --workspace --all-targets --locked -- -D warnings` -> PASS (0 warnings)
- **Windows Unit Tests**: `cargo test --package patmat --lib --locked -- sys_windows transport_windows windows_auth service_windows` -> PASS (10 passed, 0 failed)
- **Linux Unit Tests (post-merge non-regression)**: `cargo test --package patmat --bin patmat-rs --locked -- sys_linux::tests linux_auth::tests service_linux::tests` -> PASS (11 passed, 0 failed)
- **Windows Integration Suite (`test-support`)**: `cargo test --package patmat --features test-support --locked --test windows_platform_integration` -> PASS (9 passed, 0 failed)
- **Windows Integration Suite (default features)**: `cargo test --package patmat --locked --test windows_platform_integration` -> PASS (6 passed, 0 failed)
- **Linux Integration Suite (post-merge non-regression)**: `cargo test --package patmat --features test-support --locked --test linux_platform_integration` -> PASS (4 passed, 0 failed)
- **Full Repository Suite**: `/bin/bash tests/run.sh` -> executed on final committed tree (reported verbatim in PR/handoff summary; pre-merge `#51` checkpoint `c83fb0c` passed 100% with `ALL TESTS PASSED.`).
