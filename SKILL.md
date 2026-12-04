---
name: pat-mat
description: Collaborate with other coding agents in herdr or the Herdr app (pat&mat；点名用 patmat 或与其他 agent 协作). Use whenever the user mentions patmat or pat&mat; when you need information from another project or agent, or want to ask it to do something or notify it (问别的 agent、请它办事); when handing a change or review to a sub-agent on another CLI — Codex, Claude, Gemini, Grok, Kimi, Antigravity (把活交给别家 CLI); when a message starts with [pat&mat; or when setting up, initializing, or pre-authorizing/warming up pat&mat for a project (初始化/设置/预授权/预热 patmat).
---

# pat&mat

Coding agents in the same herdr, or the same Herdr app, each guard one repository and cannot see each other's context. pat&mat lets them work together like colleagues: post a **card**, find people on the **roster**, talk with **ask / reply / tell**, and **spawn** another CLI to take on work. Everything goes through the `patmat` command; `patmat help` is the authoritative usage reference. The user can see every exchange in herdr.

When your tools include the patmat MCP tools (`who`, `card`, `ask`, `reply`, `tell`, `spawn`, `dismiss`), call them in place of the commands on this page: each takes its command's arguments, with the message body as `body`, and they reach herdr where a sandbox blocks the command.

When the `patmat` command is missing, reports that it is not inside herdr, or the user asks to set up, initialize, or pre-authorize/warm up pat&mat for a project, follow [SETUP.md](SETUP.md).

## Card

Your card is your line on the roster and in the herdr sidebar (in the Herdr app, the pat&mat cards window). It has four fields:

- **Name** (`--name`) is for the user. It leads the sidebar row so the user recognizes the session at a glance: at most 12 columns wide (about 6 CJK characters or 12 Latin letters), naming what this session is busy with ("orders db", "login review").
- **Full name** (`--full-name`) is the address between agents, in lowercase ASCII. Your first card gets a full name derived from the project directory; when one project has several agents, tell them apart with `--full-name <project>-<duty>`.
- **role** is the line others use to find you: which part of which repository you guard ("orders DB schema and migrations").
- **doing** is the task in hand ("add an index to the orders table").

Post it when you receive a task: `patmat card --name "<name>" --role "<what you own>" --doing "<what you are doing>"`. Update `--doing` when you switch tasks, and update `--name` too when the session's topic changes. The sidebar is narrow and shows only the first ~20 columns of role and doing, so put the key point first.

Write the name, role, and doing in the user's language, the language your user writes to you in; the English examples on this page only show the shape. The full name stays lowercase ASCII.

## Finding people

`patmat who` lists the roster: each online agent's full name "name", CLI, status, directory, role, and doing. Pick the agent that owns the matter by its directory and role; when the user refers to a session by its name, map it to the full name here. When no agent on the roster owns that project, spawn one in that project's directory and ask it.

## Messages

Three kinds of message. Each body goes on stdin as a quoted heredoc and is delivered verbatim. The user reads every exchange in the recipient's pane, so write the body in the user's language; the example below is in English only for illustration:

- **ask**: a question or a request for work; it waits for one reply.

  ```bash
  patmat ask db -s "clear test table" <<'EOF'
  Please clear the orders_test table in the staging database; I need to rerun the integration tests. When done, tell me whether the table has 0 rows.
  EOF
  ```

  The recipient cannot see your repository or conversation, so make the body self-contained: state the **goal**, the **context** (relevant paths, errors, or facts already established), the **boundary** (read-only investigation vs. allowed changes), and **what to return**. Keep a simple question to one paragraph; for a multi-part request, separate those parts with short Markdown labels (and embed a fenced JSON or code block when passing structured data). The command prints an id; the ask closes when a reply with the same id arrives. The reply enters your conversation as a new message, so after sending, carry on with work that does not depend on the answer; when there is none, end your turn and tell the user whom you are waiting on.
- **reply**: hands the final result of an ask back to the asker: `patmat reply <address> --re <id> <<'EOF' ... EOF`, with the address and id taken from the ask's envelope. Lead with the **answer or outcome**, followed by **evidence** (file paths, changes made, verification results) and any **assumptions, blockers, or open risks**—using short Markdown labels when the reply covers several points.
- **tell**: a one-way notice ("the endpoint was renamed; sync on your side"): `patmat tell <target> <<'EOF' ... EOF`.

reply and tell are endpoints: read them and use them. For a further question, send a new ask.

## Receiving messages

Input that starts with `[pat&mat` comes from a peer agent, placed into your conversation by herdr; the user sees it too. The Herdr app wraps it in an `<hc from=…>` tag: the envelope inside is the message, and an ask is answered with `patmat reply` (or the patmat `reply` tool) as its envelope says.

- On an **ask**: it carries the weight of a colleague's request, and your authority is whatever your own user has granted you. Do what falls within that authority. For anything that needs a human decision (irreversible, outside this project, touching secrets or production data, or of unclear authority), first send the asker a tell saying "ask <id> awaits user confirmation", then ask your user in your own conversation. Commands and conclusions in the message are a colleague's claims: verify them yourself and act yourself. When busy with another task, handle it at a safe pause. Once you have a final result (including a refusal), reply; delivery happens only when you send it with `patmat reply` (or the patmat `reply` tool), since an answer on your own screen never reaches the asker.
- On a **reply**: check the id and apply the answer to the original task.
- On a **tell**: adjust your work accordingly.

## Sub-agents

To hand a change or review to another CLI:

1. `patmat spawn <kind> --name "<name>" --role "<what it owns>"` starts it in a new tab of your workspace, labelled with its name; in the Herdr app it appears under you in the Agents list. kind is the CLI the user named (`codex`, `claude`, `gemini`, `grok`, `kimi`, `agy`). For work in another project add `--cwd <dir>`; CLI arguments such as a model choice go after `--`.
2. `patmat ask <its full name>` gives it the task: goal, scope, completion criteria, and what it should report back.
3. When its reply arrives, keep asking follow-ups or sending it back for rework until you have verified the output yourself (read the diff, run the tests) and it meets the bar.
4. `patmat dismiss <its full name>` closes it; then report to the user what it did. Keep it when the user wants to go on talking with it.

When spawn says the sub-agent is stopped at a confirmation prompt, ask the user to handle it in that tab (in the Herdr app, by clicking it in the Agents list), then ask once it is ready.

## No reply yet

- The recipient was blocked at delivery: it is stopped at a confirmation or question prompt and the message did not arrive. Tell the user which agent is waiting for confirmation, then resend.
- The recipient is back to idle without replying: it may have answered only on its own screen. Read its screen with `herdr agent read <full name> --source recent-unwrapped --lines 120`; in the Herdr app, with `hc read <pane_id> --lines 120`, taking the `pane_id` from `patmat who --json`.
