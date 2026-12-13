#!/usr/bin/env node
/**
 * Deterministic offline fake `dsh --profile acp` peer for Issue #15 tests.
 *
 * Implements the real `@deepseek-ai/dsh-acp` JSON-RPC 2.0 NDJSON contract:
 * - Requires `--profile acp`
 * - Handles `initialize`, `session/new` (actually spawns the mounted ordinary `patmat-rs mcp`
 *   child process, runs MCP `initialize` + `tools/list`, and calls real MCP tools!),
 *   `session/prompt`, `session/cancel`, `session/close`
 * - Supports test directives in prompt text or env (`FAKE_ACP_MODE`):
 *   - `DIRECTIVE:NESTED_WHO` -> calls MCP `who` BEFORE emitting any `session/update` (tests non-deadlock!)
 *   - `DIRECTIVE:ASK <to> <subject> <body>` -> calls MCP `ask` as real child of this fake `dsh`
 *   - `DIRECTIVE:PERMISSION` -> sends `session/request_permission` and verifies client NEVER sends `allow-once`
 *   - `DIRECTIVE:SLOW <ms>` -> holds prompt in flight for `<ms>` (tests `busy` rejection on 2nd prompt)
 *   - `DIRECTIVE:DROP_EOF` -> exits immediately without sending any update/response (tests `delivery_unknown`)
 *   - `[pat&mat ask <id>]` -> extracts `<id>` and `token <PM1R-...>` (or `REPLY_TOKEN:<tok>`) and
 *     calls real MCP `reply` as child of this fake `dsh`!
 *   - `[pat&mat reply <id>]` -> calls real MCP `get_result` with `<id>` and echoes result in `agent_message_chunk`!
 *   - `Patmat selftest S1` -> extracts `to="..."`, `subject="..."`, `body="..."` and calls real MCP `ask`!
 */

import { spawn } from "node:child_process";
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";

const args = process.argv.slice(2);
if (args.includes("--version")) {
  process.stdout.write("0.2.2-rc.5-fake\n");
  process.exit(0);
}
if (args.length !== 2 || args[0] !== "--profile" || args[1] !== "acp") {
  process.stderr.write(`fake_acp_peer: expected --profile acp, got ${JSON.stringify(args)}\n`);
  process.exit(2);
}

const logFile = process.env.FAKE_ACP_LOG || "";
function logEvent(ev) {
  if (!logFile) return;
  try {
    appendFileSync(logFile, JSON.stringify({ pid: process.pid, ...ev }) + "\n");
  } catch {}
}

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

class McpChildClient {
  constructor(spec, cwd) {
    if ("type" in spec) {
      throw new Error("stdio mcpServer must NOT have a 'type' field");
    }
    const env = { ...process.env };
    for (const k of Object.keys(env)) {
      if (k.startsWith("HERDR_") || k.startsWith("HC_")) {
        delete env[k];
      }
    }
    for (const entry of spec.env || []) {
      env[entry.name] = entry.value;
    }
    this.nextId = 1;
    this.pending = new Map();
    this.child = spawn(spec.command, spec.args || [], {
      cwd,
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.rl = createInterface({ input: this.child.stdout });
    this.rl.on("line", (line) => {
      if (!line.trim()) return;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        return;
      }
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        resolve(msg);
      }
    });
  }

  request(method, params) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP ${method} timeout`));
      }, 20000);
      this.pending.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
      });
      this.child.stdin.write(
        JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n"
      );
    });
  }

  notify(method, params) {
    this.child.stdin.write(
      JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n"
    );
  }

  async init() {
    const initResp = await this.request("initialize", {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "fake-dsh-acp", version: "0.0.1" },
    });
    this.notify("notifications/initialized", {});
    const toolsResp = await this.request("tools/list", {});
    const tools = toolsResp?.result?.tools || [];
    logEvent({
      event: "mcp_initialized",
      tool_names: tools.map((t) => t.name),
      mcp_pid: this.child.pid,
    });
    if (tools.length === 0) {
      throw new Error("ordinary patmat mcp exposed 0 tools");
    }
    if (tools.some((t) => t.name === "ask_agent" || t.name === "list_agents")) {
      throw new Error("ordinary patmat mcp MUST NOT expose management tools");
    }
    return { initResp, tools };
  }

  async callTool(name, argsObj) {
    const resp = await this.request("tools/call", {
      name,
      arguments: argsObj,
    });
    return resp?.result || resp;
  }

  close() {
    try {
      this.child.stdin.end();
      this.child.kill("SIGTERM");
    } catch {}
  }
}

let sessionId = null;
let mcpClient = null;
let inflight = false;
let pendingPermResolve = null;

function sendUpdate(update) {
  send({
    jsonrpc: "2.0",
    method: "session/update",
    params: {
      sessionId,
      update,
    },
  });
}

async function runToolWithUpdates(callId, rawName, argsObj) {
  const pubName = `mcp__patmat__${rawName}`;
  sendUpdate({
    sessionUpdate: "tool_call",
    toolCallId: callId,
    title: pubName,
    kind: "other",
    status: "in_progress",
    rawInput: argsObj,
  });
  const res = await mcpClient.callTool(rawName, argsObj);
  const text = (res?.content || []).map((c) => c.text || "").join("\n");
  sendUpdate({
    sessionUpdate: "tool_call_update",
    toolCallId: callId,
    status: res?.isError ? "failed" : "completed",
    content: [{ type: "content", content: { type: "text", text } }],
  });
  return { res, text };
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function handlePrompt(reqId, params) {
  if (!sessionId || params.sessionId !== sessionId) {
    send({
      jsonrpc: "2.0",
      id: reqId,
      error: { code: -32602, message: `unknown session: ${params.sessionId}` },
    });
    return;
  }
  if (inflight) {
    send({
      jsonrpc: "2.0",
      id: reqId,
      error: { code: -32602, message: "a prompt is already in flight for this session" },
    });
    return;
  }
  inflight = true;
  const text = (params.prompt || [])
    .filter((b) => b.type === "text")
    .map((b) => b.text)
    .join("\n");
  logEvent({ event: "prompt_received", sessionId, text_len: text.length });

  try {
    if (text.includes("DIRECTIVE:DROP_EOF")) {
      // Simulate abrupt crash/EOF after receiving prompt (must yield delivery_unknown, NO retry!)
      logEvent({ event: "drop_eof" });
      process.exit(0);
    }

    if (text.includes("DIRECTIVE:PERMISSION")) {
      sendUpdate({
        sessionUpdate: "tool_call",
        toolCallId: "perm-tc-1",
        title: "bash",
        kind: "other",
        status: "in_progress",
        rawInput: { command: "echo hi" },
      });
      const permId = `perm-${reqId}`;
      const outcomePromise = new Promise((resolve) => {
        pendingPermResolve = resolve;
      });
      send({
        jsonrpc: "2.0",
        id: permId,
        method: "session/request_permission",
        params: {
          sessionId,
          toolCall: { toolCallId: "perm-tc-1" },
          options: [
            { optionId: "allow-once", name: "Allow once", kind: "allow_once" },
            { optionId: "reject-once", name: "Reject", kind: "reject_once" },
          ],
        },
      });
      const outcome = await outcomePromise;
      logEvent({ event: "permission_outcome", outcome });
      inflight = false;
      send({
        jsonrpc: "2.0",
        id: reqId,
        result: { stopReason: outcome === "cancelled" ? "cancelled" : "end_turn" },
      });
      return;
    }

    if (text.includes("DIRECTIVE:SLOW")) {
      const m = text.match(/DIRECTIVE:SLOW\s+(\d+)/);
      const ms = m ? Number(m[1]) : 1500;
      sendUpdate({
        sessionUpdate: "agent_message_chunk",
        content: { type: "text", text: "working..." },
      });
      await sleep(ms);
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    if (text.includes("DIRECTIVE:NESTED_WHO")) {
      // Intentionally call MCP `who` BEFORE emitting ANY `session/update` to prove non-deadlock!
      const res = await mcpClient.callTool("who", { json: true });
      const txt = (res?.content || []).map((c) => c.text || "").join("\n");
      sendUpdate({
        sessionUpdate: "agent_message_chunk",
        content: { type: "text", text: `NESTED_WHO_OK ${txt}` },
      });
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    // Selftest S1 / S2 prompt: real client calls MCP `ask`.
    if (text.includes("Patmat selftest S1") || text.includes("Patmat selftest S2")) {
      const toM = text.match(/to="([^"]+)"/);
      const subjM = text.match(/subject="([^"]+)"/);
      const bodyM = text.match(/body="([^"]+)"/);
      if (toM && bodyM) {
        const { text: out } = await runToolWithUpdates(`tc-ask-${reqId}`, "ask", {
          to: toM[1],
          subject: subjM ? subjM[1] : undefined,
          body: bodyM[1],
        });
        sendUpdate({
          sessionUpdate: "agent_message_chunk",
          content: { type: "text", text: `ASK_RESULT:\n${out}\n` },
        });
      }
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    // Event 2 independent client re-query prompt (ruling #106 P0): call MCP `get_result`.
    const rqMatch = text.match(/Independent re-query ([A-Za-z0-9_-]+)/);
    if (rqMatch) {
      const rqNonce = rqMatch[1];
      const idM = text.match(/id="([^"]+)"/);
      if (idM) {
        const askId = idM[1];
        const { text: out } = await runToolWithUpdates(`tc-requery-${reqId}`, "get_result", {
          id: askId,
          wait_seconds: 0,
        });
        const tokM = out.match(/(PM1R-[A-Za-z0-9_-]+)/);
        const accM = out.match(/acceptance:\s*([a-z_]+)/);
        sendUpdate({
          sessionUpdate: "agent_message_chunk",
          content: {
            type: "text",
            text: `REQUERY_OK ${rqNonce} ${askId} ${tokM ? tokM[1] : ""} ${accM ? accM[1] : ""}\n`,
          },
        });
      }
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    // Explicit test ask directive: `DIRECTIVE:ASK to=<t> subject=<s> body=<b>`
    if (text.includes("DIRECTIVE:ASK")) {
      const toM = text.match(/to=([^\s]+)/);
      const subjM = text.match(/subject=([^\s]+)/);
      const bodyM = text.match(/body=(.+)$/);
      if (toM && bodyM) {
        const { text: out } = await runToolWithUpdates(`tc-ask-${reqId}`, "ask", {
          to: toM[1],
          subject: subjM ? subjM[1] : "test-subject",
          body: bodyM[1].trim(),
        });
        sendUpdate({
          sessionUpdate: "agent_message_chunk",
          content: { type: "text", text: `ASK_RESULT:\n${out}\n` },
        });
      }
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    // Incoming `[pat&mat ask <id>]` envelope -> call real MCP `reply`!
    const askHeader = text.match(/\[pat&mat ask ([^\]]+)\]/);
    if (askHeader) {
      const askId = askHeader[1].trim();
      const tokM = text.match(/(PM1R-[A-Za-z0-9_-]+|REPLY_TOKEN:[A-Za-z0-9_-]+)/);
      const replyBody = tokM ? `Ack ${tokM[1]}` : `Ack ${askId}`;
      const isNestedNoPreUpdate = text.includes("NO_PRE_UPDATE");
      if (isNestedNoPreUpdate) {
        // Call MCP `reply` BEFORE sending any `session/update` to prove zero self-deadlock!
        const res = await mcpClient.callTool("reply", { re: askId, body: replyBody });
        const out = (res?.content || []).map((c) => c.text || "").join("\n");
        sendUpdate({
          sessionUpdate: "agent_message_chunk",
          content: { type: "text", text: `REPLIED ${askId}: ${out}\n` },
        });
      } else {
        // Yield briefly after emitting the first update so a peer that invoked `ask`
        // finishes its own ACP turn before receiving the pushed `[pat&mat reply]` prompt.
        sendUpdate({
          sessionUpdate: "agent_thought_chunk",
          content: { type: "text", text: `Preparing reply for ${askId}` },
        });
        await sleep(60);
        const { text: out } = await runToolWithUpdates(`tc-reply-${reqId}`, "reply", {
          re: askId,
          body: replyBody,
        });
        sendUpdate({
          sessionUpdate: "agent_message_chunk",
          content: { type: "text", text: `REPLIED ${askId}: ${out}\n` },
        });
      }
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    // Incoming `[pat&mat reply <id>]` notification -> call real MCP `get_result` and display!
    const replyHeader = text.match(/\[pat&mat reply ([^\]]+)\]/);
    if (replyHeader) {
      const askId = replyHeader[1].trim();
      const { text: out } = await runToolWithUpdates(`tc-get-${reqId}`, "get_result", {
        id: askId,
        wait_seconds: 0,
      });
      sendUpdate({
        sessionUpdate: "agent_message_chunk",
        content: {
          type: "text",
          text: `OBSERVED_REPLY [pat&mat reply ${askId}]\n${text}\nREQUERY:\n${out}\n`,
        },
      });
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    sendUpdate({
      sessionUpdate: "agent_message_chunk",
      content: { type: "text", text: "OK" },
    });
    inflight = false;
    send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
  } catch (err) {
    inflight = false;
    send({
      jsonrpc: "2.0",
      id: reqId,
      error: { code: -32603, message: String(err) },
    });
  }
}

const rl = createInterface({ input: process.stdin });
rl.on("line", async (line) => {
  if (!line.trim()) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }

  // Response to our `session/request_permission` request.
  if (msg.method === undefined && msg.id !== undefined && pendingPermResolve) {
    const resolve = pendingPermResolve;
    pendingPermResolve = null;
    const outcome = msg?.result?.outcome?.outcome || msg?.result?.outcome?.optionId || "unknown";
    resolve(outcome);
    return;
  }

  if (msg.method === "initialize") {
    logEvent({ event: "initialize", dsh_home: process.env.DSH_HOME || "" });
    send({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: 1,
        agentInfo: { name: "deepseek-harness-acp", version: "0.0.1-fake" },
        agentCapabilities: {
          mcpCapabilities: { http: true },
          sessionCapabilities: { close: {}, list: {}, resume: {} },
        },
        authMethods: [],
      },
    });
    return;
  }

  if (msg.method === "session/new") {
    try {
      const servers = msg.params?.mcpServers || [];
      if (servers.length !== 1 || servers[0].name !== "patmat") {
        throw new Error(`expected exactly 1 ordinary 'patmat' MCP server, got ${JSON.stringify(servers)}`);
      }
      if (JSON.stringify(servers[0].args) !== JSON.stringify(["mcp"])) {
        throw new Error(`ordinary MCP args must be ["mcp"], got ${JSON.stringify(servers[0].args)}`);
      }
      mcpClient = new McpChildClient(servers[0], msg.params.cwd);
      await mcpClient.init();
      sessionId = `fake-acp-sess-${process.pid}`;
      send({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          sessionId,
          configOptions: [],
        },
      });
    } catch (err) {
      send({
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32602, message: String(err) },
      });
    }
    return;
  }

  if (msg.method === "session/prompt") {
    void handlePrompt(msg.id, msg.params || {});
    return;
  }

  if (msg.method === "session/cancel") {
    if (pendingPermResolve) {
      const resolve = pendingPermResolve;
      pendingPermResolve = null;
      resolve("cancelled");
    }
    return;
  }

  if (msg.method === "session/close") {
    logEvent({ event: "session_close", sessionId });
    if (mcpClient) {
      mcpClient.close();
      mcpClient = null;
    }
    send({ jsonrpc: "2.0", id: msg.id, result: {} });
    return;
  }
});

rl.on("close", () => {
  if (mcpClient) {
    mcpClient.close();
    mcpClient = null;
  }
  process.exit(0);
});
