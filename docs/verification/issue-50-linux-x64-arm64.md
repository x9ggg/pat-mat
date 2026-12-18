# Issue #50 · Linux x64 (`x86_64-unknown-linux-gnu`) & Linux arm64 (`aarch64-unknown-linux-gnu`) Release, Auth, and Service Installation Verification Report

> **Scope**: Deliver Phase 3 Issue #50 (`[47] Linux x64 与 arm64 发行、认证和服务安装`; parent `#3`; ADRs `0004`, `0005`, `0008`, `0009`): separate Linux `x86_64-unknown-linux-gnu` (`linux-x64`) and `aarch64-unknown-linux-gnu` (`linux-arm64`) release packaging, `install.sh` target selection & 6-point bundle verification (plus `--from-source` + `PATMAT_REF`), separate native Linux x64 and Linux arm64 CI jobs, `systemd --user` service management (`patmatd.service`), fail-closed Linux native user authentication (Polkit `pkcheck`/`pkexec` + Linux-PAM `unix_chkpwd` interactive TTY) with `SO_PEERCRED` and `/proc/<pid>` caller-instance binding, and cross-host deterministic verification covering all 13 explicit management CLI operations and 4-desktop availability/isolation planning.
>
> **Date**: `2026-12-18` (UTC)
> **Implementation Host (Observed Read-Only)**:
> - OS / Arch: `Darwin 27.3.0 arm64` (`macos-arm64`)
> - Rust Toolchain: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1 (5f94df478 2026-08-27)`
> - Installed `rustup` targets (`rustup target list --installed`): `aarch64-apple-darwin` ONLY (global user toolchains were NOT mutated)
>
> **Redaction & Isolation**: Zero credentials, tokens, passwords, private prompts, or real terminal screens are persisted. All automated tests run inside isolated temporary sandboxes (`HOME`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `PATMAT_STATE_DIR`, `PATMAT_CONFIG_DIR`, `PATMAT_SOCKET`, `PATMAT_TEST_MODE=1`) with zero mutations to user dotfiles, live `systemd --user`, or paid live LLM APIs.

---

## 1. Executive Summary (Strictly Separated by `linux-x64` vs `linux-arm64` and Verification Layer)

| Target Platform | Rust Target Triple | (a) Source, Unit & Cross-Host Deterministic Tests + CI Definition | (b) Local Cross-Compile Check (on `macos-arm64` Host) | (c) Native Linux Runtime, `systemd --user`, Polkit/PAM & Installed Bundle Execution |
| --- | --- | --- | --- | --- |
| **`linux-x64`** | `x86_64-unknown-linux-gnu` | **PASS** — `sys_linux::tests`, `linux_auth::tests`, `service_linux::tests`, `paths::tests`, `patmat-core::service::tests`, `linux_platform_integration` (4/4 incl. ELF64 `e_machine=62` 6-point verification, cross-arch rejection, systemd policy/lifecycle/queue-gate, all 13 management CLI ops, 4-desktop plan), `tests/test_install_sh.sh` (`linux-x64` packaging & dry-run), and dedicated `.github/workflows/linux-release.yml` job `linux-x64` (`runs-on: ubuntu-24.04`). | **UNVERIFIED (NOT INSTALLED)** — `x86_64-unknown-linux-gnu` Rust target and Linux linker/sysroot are not installed on this `macos-arm64` host (`rustup target list --installed` reports `aarch64-apple-darwin` only; global toolchains were NOT modified). Static `#[cfg(target_os = "linux")]` code audit performed; native compilation runs in CI job `linux-x64`. | **UNVERIFIED (NATIVE LINUX x64 HOST REQUIRED)** — Real Linux x86_64 kernel `SO_PEERCRED` + `/proc`, real `systemd --user` boot/login/re-login/manual-stop, real Polkit `pkcheck`/`pkexec` + Linux-PAM `unix_chkpwd` interactive auth, and real compiled `patmat-0.1.0-linux-x64.tar.gz` bundle execution on an isolated `linux-x64` machine/runner have NOT been executed on this `macos-arm64` host. |
| **`linux-arm64`** | `aarch64-unknown-linux-gnu` | **PASS** — `sys_linux::tests`, `linux_auth::tests`, `service_linux::tests`, `paths::tests`, `patmat-core::service::tests`, `linux_platform_integration` (4/4 incl. ELF64 `e_machine=183` 6-point verification, cross-arch rejection, systemd policy/lifecycle/queue-gate, all 13 management CLI ops, 4-desktop plan), `tests/test_install_sh.sh` (`linux-arm64` packaging & dry-run), and dedicated `.github/workflows/linux-release.yml` job `linux-arm64` (`runs-on: ubuntu-24.04-arm`). | **UNVERIFIED (NOT INSTALLED)** — `aarch64-unknown-linux-gnu` Rust target and Linux linker/sysroot are not installed on this `macos-arm64` host (`rustup target list --installed` reports `aarch64-apple-darwin` only; global toolchains were NOT modified). Static `#[cfg(target_os = "linux")]` code audit performed; native compilation runs in CI job `linux-arm64`. | **UNVERIFIED (NATIVE LINUX arm64 HOST REQUIRED)** — Real Linux aarch64 kernel `SO_PEERCRED` + `/proc`, real `systemd --user` boot/login/re-login/manual-stop, real Polkit `pkcheck`/`pkexec` + Linux-PAM `unix_chkpwd` interactive auth, and real compiled `patmat-0.1.0-linux-arm64.tar.gz` bundle execution on an isolated `linux-arm64` machine/runner have NOT been executed on this `macos-arm64` host. |

> [!IMPORTANT]
> **Strict Non-Substitution Rules**:
> 1. Running deterministic cross-host unit, packaging, and daemon/CLI integration tests on `macos-arm64` does **NOT** prove native `linux-x64` or native `linux-arm64` kernel/systemd/Polkit/PAM/ELF runtime behavior.
> 2. Passing `linux-x64` CI or native tests NEVER substitutes for `linux-arm64`, and passing `linux-arm64` NEVER substitutes for `linux-x64`. Both architectures have strictly separate packaging commands, ELF64 `e_machine` checks (`0x003e` vs `0x00b7`), CI runners (`ubuntu-24.04` vs `ubuntu-24.04-arm`), and verification rows.

---

## 2. Implemented Linux Components & Security Invariants

### 2.1 Release Packaging, `install.sh`, and Separate Linux x64 / arm64 CI
- **Release Packaging (`scripts/package-linux-release.sh`)**:
  - Builds strictly separate bundles `patmat-<version>-linux-x64.tar.gz` and `patmat-<version>-linux-arm64.tar.gz` with zero symlinks, canonical `0755`/`0644` modes, `bundle-manifest.json`, bundled `packaging/linux/io.patmat.manage.policy`, and `SHA256SUMS` (`--append-checksums` preserves both architectures in one checksum file).
  - Enforces pre-packaging ELF64 little-endian header validation (`e_machine = 3e 00` for `linux-x64`, `b7 00` for `linux-arm64`) so cross-architecture binary mix-ups fail closed immediately.
- **One-Command Installer (`install.sh`)**:
  - Maps `Linux:x86_64|amd64 -> linux-x64` and `Linux:aarch64|arm64 -> linux-arm64` (never falling back from one architecture to the other).
  - Pre-exec ELF64 header check (`verify_linux_elf_arch`) runs before executing staged `bin/patmat-rs` and before touching any existing installation, alongside `SHA256SUMS` validation and 6-point verification (`version`, `architecture`, `launcher`, `manifest`, `permissions`, `integrity`).
  - Zero-write / zero-download `--dry-run --json` advertises `service_manager: "systemd_user"` and `unit_path: "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/patmatd.service"`.
  - Preserves `--from-source` + `PATMAT_REF` fallback (including Linux C compiler `cc`/`gcc`/`clang` preflight).
- **Independent Linux CI (`.github/workflows/linux-release.yml`)**:
  - `linux-x64` job (`runs-on: ubuntu-24.04`): verifies `uname -m == x86_64`, runs `shellcheck`, `cargo fmt`, both `cargo clippy` (`--all-features` and default) with `-D warnings`, `/bin/bash tests/run.sh`, builds `x86_64-unknown-linux-gnu` release binary, packages & 6-point verifies `patmat-*-linux-x64.tar.gz`, and executes isolated `install.sh` + daemon start/status/restart/stop/uninstall smoke test.
  - `linux-arm64` job (`runs-on: ubuntu-24.04-arm`): verifies `uname -m == aarch64`, runs the exact same lint, clippy, `/bin/bash tests/run.sh`, `aarch64-unknown-linux-gnu` release build, `linux-arm64` packaging + 6-point verification, and isolated native smoke test independently.
  - `linux-msrv` matrix job: verifies Rust `1.85.0` MSRV `cargo check --workspace --all-targets --all-features --locked` separately on `ubuntu-24.04` (`linux-x64`) and `ubuntu-24.04-arm` (`linux-arm64`).

### 2.2 Linux `systemd --user` Service Management (`crates/patmat/src/service_linux.rs`, `crates/patmat-core/src/service.rs`)
- **Unit Definition (`~/.config/systemd/user/patmatd.service`, honoring `XDG_CONFIG_HOME`)**:
  - Generated strictly without credentials, tokens, or secrets; double-quote/percent escapes executable paths safely and rejects control characters.
  - Uses `Restart=on-failure`, `SuccessExitStatus=0`, `KillMode=process` (preserves independent Main Agents and detached `dsh-bridge` ACP execution processes per ADR 0009), `TimeoutStopSec=65`, `UMask=0077`, and optional `[Install]\nWantedBy=default.target` (omitted when `--no-login-autostart` is selected).
  - Manual `patmat daemon stop` writes the manual-stop session marker and exits `0` so `systemd --user` does NOT immediately restart `patmatd.service`; subsequent login session changes (`boot_id` + `systemd/private` inode identity) re-enable login auto-start cleanly.
- **Zero-Wake Passive Inspection (`inspect_systemd_unit_readonly`)**:
  - `daemon status` and `doctor --no-start` NEVER invoke `systemctl` or create directories; detects `Restart=always`, missing directives, symlinked units, and dangling `default.target.wants/patmatd.service` symlinks as `Degraded`.
- **Selective Uninstall & Queue-Resume Gate**:
  - Removes `patmatd.service` and disables `default.target.wants/patmatd.service` ONLY when ownership manifest proves the unit is installer-owned and unmodified; preserves user-edited units and personal data (`~/.config/patmat`, `~/.local/state/patmat`) unless `--purge-data` is explicitly passed.
  - In-flight uninstall guard pauses by default when running/queued/`delivery_unknown` work exists; `--continue-with-active-work` arms `queue-resume-gate.json` so reinstall + login auto-start NEVER auto-delivers pre-uninstall queued items until explicit `patmat daemon resume-queue --confirm`, while `delivery_unknown` remains isolated for `patmat manage resolve-delivery`.

### 2.3 Linux Native Authentication, `SO_PEERCRED`, and `/proc` Caller Binding (`crates/patmat/src/linux_auth.rs`, `crates/patmat/src/sys_linux.rs`, `crates/patmat/src/paths.rs`)
- **Fail-Closed Linux Native User Authentication (`linux_auth.rs`, `packaging/linux/io.patmat.manage.policy`)**:
  - Ordered provider chain:
    1. Polkit `pkcheck --action-id io.patmat.manage.authorize --allow-user-interaction` (policy enforces `<allow_any>no</allow_any>`, `<allow_inactive>auth_self</allow_inactive>`, `<allow_active>auth_self</allow_active>`, never cached `auth_self_keep` or `yes`) when policy + graphical Polkit session exist.
    2. Polkit `pkexec --disable-internal-agent --user <self> <true>` when a graphical Polkit session exists (never escalates to root).
    3. Interactive controlling-TTY password verification (`termios` `ECHO` disabled with RAII restoration, `poll` bounded to 60s timeout, `ZeroizingSecret` using `write_volatile` + `compiler_fence`) verified via Linux-PAM `unix_chkpwd <username> nonull` for headless/SSH/plain terminals.
  - **Fail-closed invariants**: NEVER invokes `sudo`; NEVER silently approves when no authenticator or interactive session exists; user denial, cancellation, or timeout aborts immediately without falling through; `pair`/`upgrade`/`revoke` always require independent authentication.
- **Peer Credentials & `/proc` Caller-Instance Binding (`sys.rs`, `sys_linux.rs`, `patmat-host/src/process.rs`)**:
  - Unix socket `SO_PEERCRED` validates exact `size_of::<libc::ucred>()`, rejects unmapped `u32::MAX` UIDs and cross-user UIDs via `validate_linux_peer_cred`.
  - `/proc/<pid>/stat` (handles spaces and nested `)` in `comm`), `/proc/<pid>/status` (real & effective UID match), `/proc/<pid>/exe` (canonical absolute path, rejects `(deleted)`), and `tty_nr` controlling TTY verification bind continuous CLI sessions strictly to the authenticated process instance (`pid`, `start_time_us`, `tty_nr`, canonical executable).
  - Prevents env-var copy, child-process/sub-agent inheritance, same-terminal reopen, deleted-exe, and PID-reuse session theft; falls back cleanly to per-operation local auth when caller binding is unavailable.
- **Linux Runtime Directory & Daemon Session Env (`paths.rs`, `client.rs`, `daemon/mod.rs`)**:
  - Prefers private `0700` `$XDG_RUNTIME_DIR/patmat` when safely owned and within Unix `sun_path` bounds, otherwise falls back cleanly to `/tmp/patmat-<uid>` (never macOS `/private/tmp`).
  - Preserves Linux session env (`XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_SESSION_TYPE`, `DBUS_SESSION_BUS_ADDRESS`, `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`) across daemon spawn while scrubbing all terminal/agent identity variables.

---

## 3. Desktop Management Client Availability & Isolation on Linux (`linux-x64` & `linux-arm64`)

| Desktop Client | `linux-x64` Status | `linux-arm64` Status | Config / Isolation Policy on Linux |
| --- | --- | --- | --- |
| **`claude-desktop`** | **UNVERIFIED / UNAVAILABLE BY DEFAULT ON LINUX** (official Linux distribution not verified here; config hint mapped to `~/.config/Claude/claude_desktop_config.json`) | **UNVERIFIED / UNAVAILABLE BY DEFAULT ON LINUX** | Per-client opt-in via `--desktop claude-desktop`; zero writes on `--dry-run`; never reported `ready` without verified live MCP connectivity; independent backup & surgical JSON merge if user installs on Linux. |
| **`antigravity-desktop`** | **UNVERIFIED ON LINUX** (shared CLI config boundary) | **UNVERIFIED ON LINUX** (shared CLI config boundary) | Classified `SharedWithCli`: `shared_cli_isolation_proven = Some(false)` on Linux -> fails closed (`BlockedNeedsIsolationProof`) so ordinary CLI sessions are NEVER silently escalated; requires explicit verified isolation proof before writing. |
| **`codex-desktop`** | **UNVERIFIED ON LINUX** (shared CLI config boundary) | **UNVERIFIED ON LINUX** (shared CLI config boundary) | Classified `SharedWithCli`: `shared_cli_isolation_proven = Some(false)` on Linux -> fails closed (`BlockedNeedsIsolationProof`), preventing ordinary `codex` CLI from inheriting `patmat-manage`. |
| **`deepseek-desktop`** | **UNVERIFIED ON LINUX** (in-app MCP settings guidance only) | **UNVERIFIED ON LINUX** (in-app MCP settings guidance only) | Never blindly writes unknown desktop JSON; provides explicit in-app settings guidance and never reports `ready` without verified connectivity. |

---

## 4. Issue #50 Acceptance Criteria Coverage Matrix

| Acceptance Criterion | Automated Evidence (Executed on `macos-arm64`) | Native Linux Gap Status |
| --- | --- | --- |
| **Linux `x64` & `arm64` separate release packaging, `install.sh` 6-point verification, `--from-source` + `PATMAT_REF`, separate CI jobs** | `linux_platform_integration::linux_x64_and_arm64_release_packaging_six_point_verification_and_ci_matrix`, `linux_platform_integration::linux_desktop_install_plans_and_from_source_ref_pinning`, `tests/test_install_sh.sh::linux_x64_and_arm64_packaging_and_install_sh_guards`, `.github/workflows/linux-release.yml` | **UNVERIFIED ON NATIVE RUNNERS** — Must execute `.github/workflows/linux-release.yml` separately on `ubuntu-24.04` (`linux-x64`) and `ubuntu-24.04-arm` (`linux-arm64`). |
| **`systemd --user` `patmatd.service` unit, login auto-start, manual stop without restart, passive zero-wake status/doctor, restart/upgrade handoff, selective uninstall & queue-resume gate** | `patmat-core::service::tests`, `service_linux::tests` (4/4), `linux_platform_integration::linux_systemd_service_policy_lifecycle_passive_status_restart_and_queue_gate` | **UNVERIFIED ON REAL `systemd --user`** — Real D-Bus `systemctl --user daemon-reload/enable/disable`, real reboot/re-login auto-start, and real cgroup `KillMode=process` survival must be verified on native Linux x64 and Linux arm64 hosts. |
| **Linux native local user auth (fail-closed, deny/cancel/timeout), `SO_PEERCRED`, `/proc` caller-instance binding (no env-copy/child/reopen/PID-reuse inheritance), per-op fallback, independent sensitive auth** | `linux_auth::tests` (4/4), `sys_linux::tests` (3/3), `paths::tests::linux_production_runtime_dir_prefers_private_xdg_and_falls_back_cleanly`, `linux_platform_integration::linux_all_13_explicit_management_cli_ops_auth_fail_closed_and_negatives` | **UNVERIFIED ON REAL LINUX KERNEL/POLKIT/PAM** — Real kernel `SO_PEERCRED`, live `/proc/<pid>`, real Polkit agent (`pkcheck`/`pkexec`), and real Linux-PAM `unix_chkpwd` TTY password verification must be verified on native Linux x64 and Linux arm64 hosts. |
| **All 13 explicit management CLI ops + 4-desktop availability/isolation** | `linux_platform_integration::linux_all_13_explicit_management_cli_ops_auth_fail_closed_and_negatives` (all 13 ops: `who`, `peek`, `send`, `ask`, `start`, `interrupt`, `answer`, `rename`, `close`, `result`, `tasks`, `cancel`, `resolve-delivery`) + `linux_desktop_install_plans_and_from_source_ref_pinning` | **UNVERIFIED WITH NATIVE LINUX `herdr`/`hc` & DESKTOP CLIENTS** — Real Linux `herdr`/`hc` workspace sessions and any installed Linux desktop client connectivity remain to be verified on native Linux x64 and Linux arm64 hosts. |

---

## 5. Native Linux x64 & Linux arm64 Closing Checklist (Required on Real Linux Runners / VMs)

Run the following independently on **both** a native `linux-x64` (`x86_64`) host and a native `linux-arm64` (`aarch64`) host (never substituting one architecture's pass for the other):

1. **Full lint, clippy, and test suite**:
   ```bash
   uname -srm
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
   cargo clippy --workspace --all-targets --locked -- -D warnings
   /bin/bash tests/run.sh
   ```
2. **Native release build, packaging, and 6-point bundle verification**:
   ```bash
   # On linux-x64:
   cargo build --release --locked --target x86_64-unknown-linux-gnu --package patmat --bin patmat-rs
   ./scripts/package-linux-release.sh --target linux-x64 \
     --binary target/x86_64-unknown-linux-gnu/release/patmat-rs \
     --out-dir dist/linux-x64 \
     --verifier-bin target/x86_64-unknown-linux-gnu/release/patmat-rs

   # On linux-arm64:
   cargo build --release --locked --target aarch64-unknown-linux-gnu --package patmat --bin patmat-rs
   ./scripts/package-linux-release.sh --target linux-arm64 \
     --binary target/aarch64-unknown-linux-gnu/release/patmat-rs \
     --out-dir dist/linux-arm64 \
     --verifier-bin target/aarch64-unknown-linux-gnu/release/patmat-rs
   ```
3. **Real `systemd --user` & native auth verification (isolated user/VM)**:
   - Install from local `file://` bundle via `./install.sh`, verify `~/.config/systemd/user/patmatd.service` and `systemctl --user is-enabled patmatd.service`.
   - Verify login auto-start, `patmat daemon stop` staying stopped (zero immediate restart loop), re-login auto-start recovery, passive `patmat daemon status` / `patmat doctor --no-start`, upgrade handoff, and selective `patmat uninstall` preserving personal data.
   - Verify real Polkit (`pkcheck`/`pkexec` with `packaging/linux/io.patmat.manage.policy`) and headless TTY Linux-PAM (`unix_chkpwd`) approval, cancel, wrong password, and 60s timeout fail-closed behavior, plus real `/proc` continuous CLI session rejection on env-copy / child shell / reopened terminal.
