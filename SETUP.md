# Setting up pat&mat

Done when: `patmat doctor` prints "All set.", and the user sees your card in the herdr sidebar or, in the Herdr app, in the pat&mat cards window.

pat&mat runs on herdr (the terminal workspace manager) and on the Herdr app (the desktop app, whose terminals run in herdr-core, `hc`). The two do not share agents; `patmat` uses whichever one the agent is running in.

1. **Install**. First tell the user what `patmat install` will change; once they agree, run `scripts/patmat install` from this skill's directory:

   - Links the `patmat` command into `~/.local/bin`, one entry point shared by every CLI.
   - For each supported CLI on this machine (Claude Code, Codex, Grok, Antigravity): links this skill into its global skill directory and appends the card pointer to the end of its global instruction file. For Antigravity it also adds a `command(patmat)` allow rule to `~/.gemini/antigravity-cli/settings.json`, so the agent can run patmat outside its terminal sandbox without an approval prompt. For Codex it also adds a `[mcp_servers.patmat]` table to `~/.codex/config.toml`, so Codex agents get patmat as MCP tools (see **MCP** below).
   - With herdr installed: installs each CLI's herdr integration, adds sidebar rows that show the card to the herdr config, and has herdr reload its config.
   - With the Herdr app installed: copies the cards mod to `~/.config/herdr-app/mods/patmat` and, the first time, opens its window when the app is running.

   The command is safe to rerun: what is already in place is skipped, an outdated card pointer, Codex MCP `env_vars`, or cards mod is updated in place, and paths occupied by something else are left untouched. Run `patmat uninstall` to cleanly remove the links, card pointers, MCP entry, and cards mod added by `patmat install`. When neither herdr nor the Herdr app is installed, first walk the user through installing one from https://herdr.dev.

2. **Fill the gaps**. Handle every item the install output marks "skipped", "todo", or "note", plus the cases it does not handle:

   - **Other CLIs** (Gemini, Kimi, etc.): find the global skill directory and the global instruction file in its docs or `--help`, symlink this skill directory into the former, and append the output of `patmat pointer` to the latter. A CLI without a skill mechanism gets only the pointer; it takes part through the instructions carried in each message envelope.
   - **User-customized sidebar** (herdr): add `$short`, `$role`, `$doing` to their existing `[ui.sidebar.agents]` rows, then run `herdr server reload-config`. Put `$short` (the name) on the first row right after `state_icon`, with at most one other short token beside it: tokens on one row share its width, and a crowded row truncates the name. The full name is shown by the built-in `agent` token.
   - **Cards window** (Herdr app): it opens from the command palette as "pat&mat cards" and floats over the layout until closed. To dock it instead, clone the user's layout (`herdr-app do layout.clone`) and add a block with `"content": { "mod": "patmat" }` where they want it; `~/.config/herdr-app/AGENTS.md` explains layouts.
   - **Codex in the Herdr app**: a Codex started by hand in an app terminal needs `codex --no-daemon`, or its commands run outside that terminal and patmat cannot tell which agent is calling. The app's own launcher and `patmat spawn` already start it that way.
   - **Sandbox**: a CLI's sandbox may block the local socket patmat talks to; patmat then exits with "cannot reach the herdr socket (Operation not permitted)", or in the Herdr app, after a 15-second wait, "cannot reach herdr-core", and asks the agent to use the MCP tool or rerun the command outside the sandbox. Agents that can request unsandboxed runs (Antigravity) recover on their own. Probe by running `patmat who` once in each CLI you will use. Codex's workspace-write sandbox blocks the socket by default (verified on 0.172); its agents use the MCP tools that install registers, which run outside the sandbox. To make the command itself work under that sandbox, this setting in `~/.codex/config.toml` lets it through, at the cost of opening all network access for that sandbox:

     ```toml
     [sandbox_workspace_write]
     network_access = true
     ```

     For other CLIs, allow `~/.config/herdr/herdr.sock` (in the Herdr app, the path in `$HC_TERMINAL_SOCKET`) along the same lines, or register the MCP server. Loosening permissions is the user's call: explain the cost, and change it once they agree.
   - **MCP**: `patmat mcp` serves the collaboration commands as MCP tools over stdio (`who`, `card`, `ask`, `reply`, `tell`, `spawn`, `dismiss`). It suits a CLI whose sandbox blocks the command, or one without a skill mechanism. Install registers it only for Codex, where the tools run outside the workspace-write sandbox; Codex passes an MCP server only the environment variables named in `env_vars`. Register it for another CLI when the user wants it there:

     ```bash
     claude mcp add --scope user patmat -- patmat mcp
     grok mcp add patmat patmat mcp
     agy mcp add patmat patmat mcp
     ```

     The server needs the session's `HERDR_ENV`, `HERDR_PANE_ID`, `HERDR_SOCKET_PATH` (herdr) or `HC_TERMINAL_ID`, `HC_TERMINAL_SOCKET`, `HC_SCOPE` (Herdr app) in its environment; Claude Code, Grok, and Antigravity pass them through on their own. Antigravity asks the user to approve each MCP tool on its first call, where the allow rule above already covers the command. Outside herdr and the Herdr app the server offers no tools. Set `PATMAT_MCP_LOG=/path/to/log` to record MCP JSON-RPC traffic to a file when troubleshooting.

3. **Verify**. Run `patmat doctor` inside herdr or the Herdr app until it prints "All set.". Run `patmat card --name "<name>" --role "<what you own>" --doing "setting up pat&mat"`, and ask the user to confirm the card appears in the sidebar or the cards window. Finally, ask the user to open a new session in each CLI and ask "which agents are online right now": if it runs `patmat who`, that CLI knows pat&mat. Sessions already open read the newly added pointer only after a restart.
