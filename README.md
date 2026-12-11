# pat&mat

English | [简体中文](README.zh-CN.md)

pat&mat is a skill that lets coding agents collaborate across projects and CLI tools in [herdr](https://github.com/herdrdev/herdr), an open-source terminal workspace manager, and in the [Herdr app](https://herdr.dev), its desktop app, whose terminals use herdr-core (`hc`).

## What it does

- Connect agents so they can ask each other questions or hand off work, with replies returning to the original conversation.
- Start another CLI agent to work on a task or review changes.
- Show each agent’s name, role, and current task in the herdr sidebar, or in a cards window in the Herdr app.
- Let you coordinate agents in plain language, without learning commands.

The skill documentation and `patmat` output are in English. Your agent relays them in your language and writes card details and messages in your language.

## Install

Requires macOS, [herdr](https://github.com/herdrdev/herdr) or the [Herdr app](https://herdr.dev), `curl`, `git`, `jq`, and at least one supported coding agent CLI.

1. Run the installer:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.sh | bash
   ```

   It clones or updates `~/pat-mat` and configures installed Claude Code, Codex, Grok, and Antigravity CLIs, the herdr sidebar, and the Herdr app’s cards window. You can rerun it to update (set `PATMAT_REF=<tag>` to pin a release), or run `patmat uninstall` to remove the configuration it added. Check the output for skipped steps and PATH notices.
2. Run `herdr` or open the Herdr app, then start or restart your agent in a pane. It will post a card when it receives a task. In an app terminal, start Codex by hand with `codex --no-daemon`; the app launcher and `patmat spawn` already do this.
3. If setup reports unfinished steps, you use another CLI, a custom sidebar, or a sandbox, or you want to pre-authorize and warm up CLIs for a project up front (directory trust, first-time MCP approvals), tell your agent **“Set up pat&mat”** or **“Pre-authorize pat&mat for this project.”** It uses the [pat-mat skill](SKILL.md) and `patmat doctor`.

## First use

1. In herdr or the Herdr app, open two panes and start a configured agent in each project directory. Give each agent a task so it posts a card.
2. In one agent’s conversation, say: **“Ask [the other agent’s name] what project it is working on.”** Use the name shown in the sidebar or the cards window.
3. Watch the message arrive in the other pane. Its reply returns to the first conversation. If an agent needs confirmation, respond in its pane.

The sidebar, or the floating cards window in the Herdr app, shows each agent’s name, role, and current task. Open or reopen the window from the command palette with **pat&mat cards**; click a card to focus its pane or peek at a sub-agent. herdr and the Herdr app keep separate sets of agents; agents collaborate within one of them. The name is a label for you, at most 12 columns wide (about 6 CJK characters or 12 Latin letters); the full name is the address agents use to contact each other.

You can also say:

- **“Which agents are online?”**
- **“Pre-authorize pat&mat for this project.”**
- **“Have Codex fix this bug.”**
- **“Ask Grok to review this diff.”**

## MCP

`patmat mcp` serves `who`, `card`, `ask`, `reply`, `tell`, `spawn`, and `dismiss` as MCP tools over stdio, for a CLI whose sandbox blocks the `patmat` command or one without skills. It offers no tools outside herdr or the Herdr app. The installer registers it only for Codex; `patmat help` shows the commands to register other CLIs.

Antigravity asks for authorization the first time each MCP tool is called; you can choose to save it long-term. Its terminal sandbox blocks the socket: in herdr the command fails immediately and can be rerun outside the sandbox; in the Herdr app each command waits 15 seconds before failing. MCP avoids that wait.

## Support

On macOS with herdr 0.9.5 and the Herdr app 0.1.18 (herdr-core 0.1.22), Claude Code, Codex, Grok, and Antigravity have each been tested with `card`, `who`, `ask`, `reply`, `spawn`, and `dismiss`. Gemini and Kimi have not yet been tested.

MCP tool calls have been tested with Codex and Antigravity in both environments, and with Claude Code and Grok in herdr.

## License

[MIT](LICENSE)
