# Claude Desktop (`claude-desktop`) Management Integration

> Scope: Phase 1 management entry for **Claude Desktop** (`/Applications/Claude.app`), sharing the resident Rust Daemon and management MCP protocol (`patmat mcp --manage --client claude-desktop`).
> Claude Desktop uses its own dedicated config file (`~/Library/Application Support/Claude/claude_desktop_config.json`) and management identity (`mgr:claude-desktop`, `pane_id=null`, `session_id=null`), completely separate from Claude Code (`claude`, `~/.claude.json`).

## 1. Verified Product Identity & Provenance Policy

| Field | Value |
| --- | --- |
| Management client ID | `claude-desktop` |
| Display name | `Claude Desktop` |
| Application bundle | `/Applications/Claude.app` (observed version `18.19841.1`) |
| `CFBundleIdentifier` | `com.anthropic.claudefordesktop` |
| Code-signing identifier | `com.anthropic.claudefordesktop` |
| Apple Developer Team ID | `Q6L2SF6YDW` (`Developer ID Application: Anthropic PBC (Q6L2SF6YDW)`) |
| Main executable | `Contents/MacOS/Claude` |
| Signing policy | `apple_generic_developer_id` (`Security.framework` designated requirement verified at pair & connect) |
| Active launch-chain policy | `policy_version = 1`: **direct launch only** (`Contents/MacOS/Claude -> patmat-rs`) |
| Conversation attribution | `ConnectionLocal` (`v_<32hex>` per MCP connection; generic `_meta.{conversation_id,session_id,thread_id}` ignored) |
| Dedicated MCP config | `~/Library/Application Support/Claude/claude_desktop_config.json` (`0600`) |
| Claude Code config (untouched) | `~/.claude.json` (`0600`) |

### Strict Separation from Claude Code & Candidate Helpers

- **Same Team ID never grants access.** Both Claude Code CLI (`~/.local/share/claude/versions/*`, signing ID `com.anthropic.claude-code`) and `~/Applications/Claude Code URL Handler.app` (bundle ID `com.anthropic.claude-code-url-handler`, signing ID `com.anthropic.claude-code`) are signed by Anthropic Team `Q6L2SF6YDW`, yet both are **unconditionally rejected** at pairing (`auth_denied`) and at runtime provenance (`tools/list -> []`, `ask_agent`/`get_result -> auth_denied`).
- **Statically observed helpers are denied until proven in live GUI runs.** `Claude Helper.app` (`com.anthropic.claudefordesktop.helper`), `Claude Helper (Renderer/GPU/Plugin).app`, and `Contents/Helpers/*` are NOT allowlisted in `policy_version = 1` per ruling #83. During human live verification, check the actual parent process of `patmat-rs` (see §5 below); if Claude Desktop spawns MCP servers via a specific signed helper instead of `Contents/MacOS/Claude`, record the observed chain and update the profile only with exact verified helper identity.
- **No credentials in config files.** Pairing stores a 32-byte random token only in `~/.local/state/patmat/credentials/claude-desktop.token` (`0600`). Never copy tokens or secrets into `claude_desktop_config.json`.

## 2. Prerequisites (Human-Gated)

1. Confirm the installed binaries and versions:
   ```bash
   which patmat
   patmat --version
   patmat daemon status
   herdr --version
   hc --version
   ```
2. Verify `/Applications/Claude.app` signature in a normal macOS user session:
   ```bash
   plutil -p /Applications/Claude.app/Contents/Info.plist | grep -E 'CFBundleIdentifier|CFBundleShortVersionString|CFBundleExecutable'
   codesign -d -r- -vv /Applications/Claude.app
   codesign --verify --deep --strict --verbose=2 /Applications/Claude.app
   ```
   Expected: `CFBundleIdentifier = com.anthropic.claudefordesktop`, `TeamIdentifier=Q6L2SF6YDW`, `valid on disk`, `satisfies its Designated Requirement`.
3. Confirm explicit authorization for modifying `~/Library/Application Support/Claude/claude_desktop_config.json` and for any paid model calls during live verification.

## 3. Pairing Claude Desktop

Run from an interactive terminal (Touch ID / macOS LocalAuthentication prompt is required):

```bash
patmat manage pair claude-desktop --app "/Applications/Claude.app"
```

What this does:
1. Prompts for Touch ID / password via macOS `LocalAuthentication`.
2. Inspects `/Applications/Claude.app` via `Security.framework`, verifying `com.anthropic.claudefordesktop`, Team `Q6L2SF6YDW`, and Apple Developer ID anchor BEFORE creating or rotating credentials.
3. Persists a v2 product-bound origin record in the daemon SQLite store and writes a private `0600` credential file at `~/.local/state/patmat/credentials/claude-desktop.token`.
4. Prints the credential-free `patmat-manage` JSON snippet and reload instructions.

Verify pairing status (requires interactive auth):

```bash
patmat manage connections
```

## 4. Registering `patmat-manage` in `claude_desktop_config.json`

1. **Back up first** (and check whether the file is a symlink so you edit the target in place and preserve symlinks):
   ```bash
   ls -la "$HOME/Library/Application Support/Claude/claude_desktop_config.json" "$HOME/.claude.json"
   cp -p "$HOME/Library/Application Support/Claude/claude_desktop_config.json" \
         "$HOME/Library/Application Support/Claude/claude_desktop_config.json.bak.$(date +%Y%m%d-%H%M%S)"
   ```
2. **Merge** the `patmat-manage` server into `mcpServers` inside `~/Library/Application Support/Claude/claude_desktop_config.json`, preserving all unrelated top-level keys and unrelated MCP servers. Replace `/Users/nineofour/.local/bin/patmat` with the actual absolute path printed by `which patmat` (or `patmat manage pair`):
   ```json
   {
     "mcpServers": {
       "patmat-manage": {
         "command": "/Users/nineofour/.local/bin/patmat",
         "args": ["mcp", "--manage", "--client", "claude-desktop"]
       }
     }
   }
   ```
   - Do **NOT** edit `~/.claude.json`.
   - Do **NOT** add tokens, passwords, or environment secrets to `claude_desktop_config.json`.
3. **Reload Claude Desktop**: fully quit Claude Desktop (`Cmd+Q`) and launch it again.

## 5. Human Verification Procedure

Run these checks against both `herdr` and `hc` / Herdr app targets:

1. **Observe real MCP launch chain**:
   ```bash
   pgrep -fl "patmat.*--manage.*claude-desktop"
   # Replace <PID> with the patmat-rs PID above:
   ps -o pid,ppid,lstart,command -p <PID>
   ps -o pid,ppid,lstart,command -p $(ps -o ppid= -p <PID>)
   ```
   Confirm the parent is `/Applications/Claude.app/Contents/MacOS/Claude` (or record the exact signed helper if different).
2. **Verify active connection**:
   ```bash
   patmat manage connections
   ```
   Confirm `claude-desktop` reports `active_connections = 1`.
3. **Discover targets**: In a Claude Desktop chat, invoke `list_agents` and confirm it exposes strictly 3 tools (`list_agents`, `ask_agent`, `get_result`) and lists live targets across `herdr` and `hc`.
4. **Ask with unique nonce**: Invoke `ask_agent` to a real target in `herdr` (and repeat for `hc`) with a unique marker (e.g., `CLAUDE-DESK-LIVE-<date>-<nonce>`). Record the returned `ask_id`.
5. **Disconnect & late reply recovery**:
   - Quit Claude Desktop (`Cmd+Q`) before the target replies.
   - Run `patmat manage connections` and verify `active_connections` drops to `0`.
   - Have the target agent submit an explicit reply (`patmat reply <ask_id>`).
   - Relaunch Claude Desktop and invoke `get_result` with the original `<ask_id>`.
   - Verify the late reply is returned and `from.id == "mgr:claude-desktop"`, `from.pane_id == null`, and the original `connection_id`/`conversation_id` are preserved.
6. **Concurrent Claude Code non-confusion**:
   - Keep a real Claude Code (`claude`) agent running in `herdr` or `hc` at the same time.
   - Send one ask from Claude Desktop (`ask_agent`) and one ask from Claude Code (`patmat ask` / ordinary MCP `ask`) to the same target.
   - Confirm the target sees `from=mgr:claude-desktop#... (management)` on Desktop's ask and the pane's ordinary agent identity on Claude Code's ask, with zero cross-wiring and no ability for Claude Code to invoke `patmat-manage`.

## 6. Disabling vs. Revoking

- **Disable connection only (keeps pairing credentials for later re-enable)**:
  1. Remove `"patmat-manage"` from `~/Library/Application Support/Claude/claude_desktop_config.json` (preserving unrelated servers and leaving `~/.claude.json` untouched).
  2. Fully quit (`Cmd+Q`) and restart Claude Desktop.
  3. Confirm `patmat manage connections` shows `active_connections = 0` and Claude Desktop no longer sees `patmat-manage` tools.
- **Revoke authorization completely (invalidates active sessions immediately and deletes credential file)**:
  1. Run (requires Touch ID / LocalAuthentication):
     ```bash
     patmat manage revoke claude-desktop
     ```
  2. Confirm `~/.local/state/patmat/credentials/claude-desktop.token` is removed, any open Claude Desktop MCP connection immediately returns `[]` on `tools/list` and `credential_revoked` / `auth_denied` on tool calls.
  3. Historical replies remain preserved in the daemon store and can still be queried via explicit management CLI:
     ```bash
     patmat manage result <ask_id>
     ```
  4. Remove `"patmat-manage"` from `claude_desktop_config.json` if not re-pairing.
