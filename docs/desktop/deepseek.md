# DeepSeek Harness Desktop (`deepseek-desktop`) Management Setup & Human Runbook

This guide covers connecting **DeepSeek Harness Desktop** (`/Applications/DeepSeek Harness.app`, verified against `0.3.0-rc.1` and `0.3.0-rc.2`) to the local `pat&mat` resident Rust daemon as an authenticated management entry (`mgr:deepseek-desktop`).

> **Independent of `dsh` CLI (Issue #15):** DeepSeek Harness Desktop (`0.3.0-rc.1` / `0.3.0-rc.2`) is paired, configured, and verified completely independently of the terminal `dsh` CLI (`0.2.2-rc.5`). You do **not** need `dsh` as a target peer, and you must **not** edit `~/.dsh/profiles/desktop/cordis.patch.yml` or invent undocumented config file paths.

---

## 1. Verified Product Identity & Provenance Policy

| Field | Value |
|---|---|
| Management client ID | `deepseek-desktop` |
| Management identity | `mgr:deepseek-desktop` (`pane_id=null`, `session_id=null`) |
| Application bundle | `/Applications/DeepSeek Harness.app` |
| Observed versions | `0.3.0-rc.1` (Phase C), `0.3.0-rc.2` (Phase 1 candidates `5ef039c` & `8dd8ab2`) |
| `CFBundleIdentifier` / Signing ID | `com.deepseek.dsh` |
| Apple Developer Team ID | `NAN929V4UM` (`Developer ID Application: Hangzhou DeepSeek Artificial Intelligence Co., Ltd`) |
| Main executable (anchor) | `Contents/MacOS/DeepSeek Harness` |
| Allowed signed intermediate helper | `Contents/Frameworks/DeepSeek Harness Helper.app/Contents/MacOS/DeepSeek Harness Helper` (`com.deepseek.dsh.helper`, Team `NAN929V4UM`) |
| Registration surface | In-app Connectors UI (`插件 → 实验性插件 → 启用连接器 (@deepseek-ai/dsh-client-ui-connectors) → 插件 → 连接器 → 添加 MCP 服务器`) — `SettingsUi` / `InAppSettingsOnly`, **zero credentials in config** *(CLI/JSON output from `patmat manage pair` is in English; Chinese UI menu labels observed on-device are preserved here)* |
| Conversation attribution | `ConnectionLocal` (`v_<32hex>` per connection + JSON-RPC ID + durable `ask_id`; generic `_meta` keys ignored) |

### Explicitly Rejected Launchers

Even if a valid paired credential file exists on disk, the daemon rejects (`tools/list -> []`, `tools/call -> auth_denied`) any MCP invocation launched through:

- External `dsh` CLI (`/opt/homebrew/bin/dsh`) or bundled `Contents/Resources/runtime/cli/bin/dsh`
- External `node` (`/opt/homebrew/bin/node`) or bundled `Contents/Resources/runtime/bin/node`
- Bundled CLI shim `Contents/Resources/runtime/cli/link-entry` (despite sharing Team ID `NAN929V4UM`)
- Non-utility Electron helpers: `DeepSeek Harness Helper (Renderer)`, `(GPU)`, and `(Plugin)`
- Interactive shells (`sh`, `bash`, `zsh`, etc., as normal child processes; see the in-app `bash -> execve` residual risk below), terminal hosts (`herdr`, `hc`), or unsigned/ad-hoc helpers
- Any non-matching IPC peer executable (live peer identity must match the daemon’s own verified canonical `patmat-rs` binary)

### Known Residual Host-Architecture Risk (`dsh-desktop-host` `bash -> execve` In-Place Replacement)

> [!WARNING]
> **Residual Risk Disclosure (analogous to Claude Desktop `#234` Artifact `full-access` in [`docs/desktop/claude.md`](claude.md)):**
> In `/Applications/DeepSeek Harness.app` (`0.3.0-rc.1` / `0.3.0-rc.2`), the signed `dsh-desktop-host` process (`Contents/MacOS/DeepSeek Harness`, `com.deepseek.dsh`, Team `NAN929V4UM`) directly spawns **both** Connectors UI MCP stdio servers **and** the in-app coding agent’s `bash` tool shells.
>
> - **Normal `bash` invocation IS blocked**: Running `patmat-rs mcp --manage --client deepseek-desktop` as a child of `bash` produces the process chain `patmat-rs -> bash -> DeepSeek Harness`, which fails closed (`tools/list -> []`, `auth_denied`) via `FORBIDDEN_SHELL_AND_HOST_BASENAMES`.
> - **In-place `execve(2)` residual risk**: If an in-app agent with `bash` tool access executes POSIX `exec <patmat-rs> mcp --manage --client deepseek-desktop`, `execve(2)` replaces the `bash` executable image in-place while retaining the same PID and `ppid = dsh-desktop-host` (`intermediates: []`). From kernel parent-PID ancestry alone, that process is indistinguishable from a legitimate Connectors UI `main_app_direct` launch (confirmed during Batch 4 forensic testing on `0.3.0-rc.2`).
> - **Mitigations & operational guidance**:
>   1. Keep autonomous or untrusted `bash` tool execution disabled or gated behind explicit human approval while `deepseek-desktop` is paired.
>   2. Run `patmat manage revoke deepseek-desktop` when you do not actively need DeepSeek Harness Desktop management access or before running untrusted prompts/workspaces inside the app.
>   3. Defense-in-depth limits the `patmat-manage` surface strictly to read-only discovery and explicit Q&A (`list_agents`, `ask_agent`, `get_result` — zero file-write, shell-execution, `spawn`, or `dismiss` tools), enforces live `patmat-rs` peer executable identity, and keeps credentials out of DeepSeek config files.
>   4. Eliminating this residual risk requires an upstream DeepSeek Harness boundary separating Connectors MCP server launches from agent `bash` tool spawns (for example, a dedicated signed helper binary or connection-scoped broker identity).

---

## 2. Prerequisites

1. `patmat` CLI installed and the verified `patmat-rs` binary built at an absolute path (for example `/Users/example/pat-mat/target/release/patmat-rs`; `patmat manage pair deepseek-desktop` prints this exact canonical path).
2. At least one live non-`dsh` target agent running in `herdr` and/or `hc` / Herdr app (for example a `codex` session).
3. Human operator present at a local TTY to authorize Touch ID / LocalAuthentication and interact with DeepSeek Harness Desktop Settings UI.

---

## 3. Step-by-Step Setup & Human Acceptance Runbook

### Step 1: Verify the native application signature

Run in your normal macOS terminal session:

```bash
plutil -p "/Applications/DeepSeek Harness.app/Contents/Info.plist" | grep -E "CFBundleIdentifier|CFBundleShortVersionString|CFBundleExecutable"
codesign --verify --strict --verbose=2 "/Applications/DeepSeek Harness.app"
codesign -d -r- -vv "/Applications/DeepSeek Harness.app"
```

Expected:
- `CFBundleIdentifier` = `com.deepseek.dsh`, `CFBundleShortVersionString` = `0.3.0-rc.1` or `0.3.0-rc.2`, `CFBundleExecutable` = `DeepSeek Harness`.
- `valid on disk` and `satisfies its Designated Requirement`.
- `TeamIdentifier=NAN929V4UM`.

### Step 2: Pair `deepseek-desktop` (requires human Touch ID / LocalAuthentication)

```bash
patmat manage pair deepseek-desktop --app "/Applications/DeepSeek Harness.app"
```

What this does:
1. Prompts for local human authentication (Touch ID / password via `LocalAuthentication`).
2. Verifies `/Applications/DeepSeek Harness.app` via `Security.framework` against `com.deepseek.dsh` + Team `NAN929V4UM` + Apple Generic Developer ID policy **before** generating a credential.
3. Stores a 32-byte random credential in a private `0600` file under the daemon’s state directory (never written into DeepSeek’s config).
4. Prints credential-free Settings UI registration fields in English, pointing directly to the daemon’s verified canonical `patmat-rs` binary:

```text
Server name: patmat-manage
Command: /Users/example/pat-mat/target/release/patmat-rs
Args: mcp --manage --client deepseek-desktop
```

### Step 3: Register `patmat-manage` in DeepSeek Harness Desktop Connectors UI (`0.3.0-rc.1` / `0.3.0-rc.2`)

> [!IMPORTANT]
> **CRITICAL — Enter `Args` as 4 Separate Array Items (Do NOT Paste One Space-Separated String):**
> DeepSeek Harness Desktop’s Connectors UI (`@deepseek-ai/dsh-client-ui-connectors`) passes `config.args` directly to `StdioClientTransport` (`child_process.spawn`) with **no shell word-splitting**.
> Even though `patmat manage pair` displays `Args: mcp --manage --client deepseek-desktop` on one line, you **MUST** add **4 separate argument entries** in the Connectors UI form:
> 1. `mcp`
> 2. `--manage`
> 3. `--client`
> 4. `deepseek-desktop`
>
> Entering all four tokens as a single item saves a 1-element YAML array (`args: ["mcp --manage --client deepseek-desktop"]`), causing `patmat-rs` to exit immediately with exit code `2` (`unknown patmat-rs subcommand`) before contacting the daemon and leaving `patmat-manage` stuck in `disconnected`.

1. Open **DeepSeek Harness Desktop** and navigate to:
   **`插件` → `实验性插件` → 启用 `连接器`（`@deepseek-ai/dsh-client-ui-connectors`）→ `插件` → `连接器` → `添加 MCP 服务器`**
2. Fill in the MCP server form with zero credentials:
   - **传输方式 (Transport)**: `本地命令`
   - **名称 (Name)**: `patmat-manage`
   - **命令 (Command)**: verified absolute path to `patmat-rs` printed by `patmat manage pair` (for example `/Users/example/pat-mat/target/release/patmat-rs`)
   - **参数 (Args)**: **4 separate items**: `mcp`, `--manage`, `--client`, `deepseek-desktop` (`["mcp", "--manage", "--client", "deepseek-desktop"]`)
   - **环境变量及凭据 (Env / credentials)**: leave empty (do **not** paste tokens or credentials into UI settings).
3. Do **not** manually edit `~/.dsh/profiles/desktop/cordis.patch.yml` or any `dsh` CLI profile.
4. Confirm the in-app **`「运行本地命令？」`** prompt and verify the connection becomes active (no app restart is required).

### Step 4: Observe real launcher provenance & CLI isolation

While DeepSeek Harness Desktop has `patmat-manage` running:

```bash
patmat manage connections --json
ps -axo pid,ppid,comm | grep -E "patmat|DeepSeek"
```

Verify:
1. `manage connections --json` shows `client_id: "deepseek-desktop"` with `active_connections: 1`.
2. Record the actual parent process of `patmat-rs mcp --manage --client deepseek-desktop` (expected: `Contents/MacOS/DeepSeek Harness` via `dsh-desktop-host`, or `Contents/Frameworks/DeepSeek Harness Helper.app/Contents/MacOS/DeepSeek Harness Helper`).
3. Confirm CLI isolation: running `patmat-rs mcp --manage --client deepseek-desktop` directly from a terminal shell (or via `dsh` / `node`) exposes `tools/list -> []` and rejects `tools/call` with `auth_denied`.

### Step 5: Execute live cross-session Q&A and re-query (both hosts)

Repeat once against a real non-`dsh` target in **`herdr`** and once against a real non-`dsh` target in **`hc` / Herdr app**:

1. In a DeepSeek Harness Desktop conversation, ask the assistant to call `list_agents` on `patmat-manage`. Confirm it sees cross-session targets without needing any `dsh` agent.
2. Call `ask_agent` to a disambiguated target address (e.g. `herdr/<session>/<name>@<pane>` or `hc/app/<name>@<term>`) with a fresh unique nonce (e.g. `NONCE-DSH-LIVE-<date>-<rand>`). Record the returned `id` (`ask_id`).
3. Verify the target terminal receives `[pat&mat ask <ask_id>]` containing the nonce and management sender identity (`mgr:deepseek-desktop`).
4. In the target agent, explicitly reply via `patmat reply <ask_id>` echoing the unique nonce.
5. Confirm the reply is visible in the initiating DeepSeek Harness Desktop conversation.
6. Perform an independent `get_result` call by the original `ask_id` and confirm the persisted reply matches.
7. Disconnect/restart test: send a second ask, disable `patmat-manage` (or restart DeepSeek Harness Desktop) so `active_connections` drops to `0`, have the target submit a late reply while disconnected, re-enable/reconnect, and call `get_result` with the original `ask_id` to confirm recovery.

### Step 6: Disable, delete via UI, revoke, and verify cleanup

1. **Disable live (no restart needed)**: in **`插件` → `连接器`**, toggle `patmat-manage` OFF and confirm the stdio process exits immediately (`active_connections` drops `1 → 0` live without restarting DeepSeek Harness Desktop).
2. **Delete via UI**: open **`编辑 patmat-manage → 删除`** (and optionally disable experimental `连接器` if no longer needed). Do **not** manually edit `~/.dsh/profiles/desktop/cordis.patch.yml`; UI deletion restores `cordis.patch.yml` byte-for-byte to its original SHA-256.
3. **Revoke the pairing** (requires Touch ID / LocalAuthentication):

```bash
patmat manage revoke deepseek-desktop
```

4. Confirm `tools/list` returns `[]` and calls fail with `auth_denied` if invoked after revocation.
5. Confirm historical results remain persisted in the daemon database (recoverable via `patmat manage result <ask_id>` or after explicit re-pairing).

---

## 4. Troubleshooting

| Symptom | Cause | Next Step |
|---|---|---|
| Connector stays `disconnected` immediately after adding it in Connectors UI (0 `manage_authorize` attempts in `daemon.log`) | All arguments were entered as a single space-separated item (`["mcp --manage --client deepseek-desktop"]`) so `patmat-rs` exited with code `2` before contacting the daemon | Edit `patmat-manage` in Connectors UI and enter **4 separate `Args` items**: `mcp`, `--manage`, `--client`, `deepseek-desktop` |
| `manage pair` exits `9` with `auth_denied` | Bundle ID is not `com.deepseek.dsh`, Team ID is not `NAN929V4UM`, or `codesign` failed | Pass `/Applications/DeepSeek Harness.app` and verify signature with `codesign --verify --strict` |
| `tools/list` returns `[]` inside DeepSeek Desktop | Not paired, revoked, credential rotated, wrong `patmat-rs` binary path, or launched via an unapproved intermediate (`node`, `dsh`, `link-entry`, shell) | Check `patmat manage connections --json` and inspect `ps -axo pid,ppid,comm` for the `patmat-rs` parent chain |
| `ask_agent` returns `ambiguous_target` | Multiple sessions share the same short name | Use a qualified target from `list_agents` (`herdr/<session>/<name>@<pane>` or `hc/app/<name>@<term>`) |
| `ask_agent` returns `stale_instance` or `target_not_found` | Target pane closed, restarted, or wrong address | Re-run `list_agents` to obtain the current live address |
| `daemon_unavailable` | Resident daemon cannot be reached or started | Run `patmat doctor` and `patmat daemon status` |
