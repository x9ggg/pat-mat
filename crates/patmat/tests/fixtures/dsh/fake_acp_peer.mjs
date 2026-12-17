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
import { appendFileSync, closeSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";

function readMockControl(envName, fileName) {
  if (process.env[envName]) return process.env[envName];
  const ms = process.env.MOCK_STATE;
  if (!ms) return "";
  const p = join(ms, fileName);
  if (!existsSync(p)) return "";
  try {
    return readFileSync(p, "utf8").trim();
  } catch {
    return "";
  }
}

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

// Consume in-memory credential pipe FD if passed by `dsh-bridge` (never logs token values!).
let inMemoryCredKeys = [];
let inMemoryCredFdUsed = false;
if (process.env.PATMAT_DSH_CRED_FD) {
  const fd = Number.parseInt(process.env.PATMAT_DSH_CRED_FD, 10);
  delete process.env.PATMAT_DSH_CRED_FD;
  if (Number.isInteger(fd) && fd >= 3) {
    try {
      const raw = readFileSync(fd, "utf8");
      const parsed = JSON.parse(raw);
      if (parsed && parsed.records && typeof parsed.records === "object") {
        inMemoryCredKeys = Object.keys(parsed.records).sort();
      }
      inMemoryCredFdUsed = true;
    } finally {
      try {
        closeSync(fd);
      } catch {}
    }
  }
}
logEvent({
  event: "startup",
  dsh_home: process.env.DSH_HOME || "",
  home: process.env.HOME || "",
  in_memory_cred_fd_used: inMemoryCredFdUsed,
  in_memory_cred_keys: inMemoryCredKeys,
  env_keys: Object.keys(process.env).sort(),
});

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
let cancelCurrentTurn = null;
let currentModelValue = JSON.stringify(["deepseek-official", "deepseek-v4-flash"]);
let heldS3AskId = null;

function sleepCancellable(ms) {
  return new Promise((resolve) => {
    let done = false;
    const timer = setTimeout(() => {
      if (!done) {
        done = true;
        cancelCurrentTurn = null;
        resolve(false);
      }
    }, ms);
    cancelCurrentTurn = () => {
      if (!done) {
        done = true;
        clearTimeout(timer);
        cancelCurrentTurn = null;
        resolve(true);
      }
    };
  });
}

function waitForFileOrCancel(filePath, maxMs = 30000) {
  return new Promise((resolve) => {
    let done = false;
    const started = Date.now();
    const finish = (res) => {
      if (!done) {
        done = true;
        clearInterval(iv);
        cancelCurrentTurn = null;
        resolve(res);
      }
    };
    const iv = setInterval(() => {
      if (existsSync(filePath)) {
        finish("file");
      } else if (Date.now() - started >= maxMs) {
        finish("timeout");
      }
    }, 25);
    cancelCurrentTurn = () => finish("cancelled");
    if (existsSync(filePath)) {
      finish("file");
    }
  });
}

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
      const ansM = text.match(/DIRECTIVE:PERMISSION(?:\s+ANSWER=([^\n]+))?/);
      const approvedText = ansM && ansM[1] ? ansM[1].trim() : "";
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
          toolCall: { toolCallId: "perm-tc-1", title: "Run shell command: echo hi" },
          options: [
            { optionId: "allow-once", name: "Allow once", kind: "allow_once" },
            { optionId: "reject-once", name: "Reject", kind: "reject_once" },
          ],
        },
      });
      const outcome = await outcomePromise;
      logEvent({ event: "permission_outcome", outcome });
      if (outcome !== "cancelled") {
        sendUpdate({
          sessionUpdate: "tool_call_update",
          toolCallId: "perm-tc-1",
          status: outcome === "reject-once" ? "failed" : "completed",
          content: [{ type: "content", content: { type: "text", text: `perm:${outcome}` } }],
        });
        if (approvedText) {
          sendUpdate({
            sessionUpdate: "agent_message_chunk",
            content: {
              type: "text",
              text: outcome === "reject-once" ? `REJECTED:${approvedText}` : approvedText,
            },
          });
        }
      }
      inflight = false;
      send({
        jsonrpc: "2.0",
        id: reqId,
        result: { stopReason: outcome === "cancelled" ? "cancelled" : "end_turn" },
      });
      return;
    }

    if (text.includes("DIRECTIVE:WAIT_FILE_PERMISSION")) {
      const m = text.match(/DIRECTIVE:WAIT_FILE_PERMISSION\s+(\S+)\s+(.+)/);
      const gatePath = m ? m[1] : "";
      const approvedText = m ? m[2].trim() : "UNLOCKED_AFTER_REATTACH";
      sendUpdate({
        sessionUpdate: "agent_thought_chunk",
        content: { type: "text", text: "waiting for gate before permission request..." },
      });
      const waitRes = await waitForFileOrCancel(gatePath, 30000);
      if (waitRes === "cancelled") {
        inflight = false;
        send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "cancelled" } });
        return;
      }
      sendUpdate({
        sessionUpdate: "tool_call",
        toolCallId: `perm-detached-${reqId}`,
        title: "bash",
        kind: "other",
        status: "in_progress",
        rawInput: { command: "echo detached-perm" },
      });
      const permId = `perm-detached-${reqId}`;
      const outcomePromise = new Promise((resolve) => {
        pendingPermResolve = resolve;
      });
      send({
        jsonrpc: "2.0",
        id: permId,
        method: "session/request_permission",
        params: {
          sessionId,
          toolCall: {
            toolCallId: `perm-detached-${reqId}`,
            title: "Approve detached command execution",
          },
          options: [
            { optionId: "allow-once", name: "Allow once", kind: "allow_once" },
            { optionId: "reject-once", name: "Reject", kind: "reject_once" },
          ],
        },
      });
      const outcome = await outcomePromise;
      logEvent({ event: "permission_outcome", outcome, detached_gate: gatePath });
      if (outcome !== "cancelled") {
        sendUpdate({
          sessionUpdate: "tool_call_update",
          toolCallId: `perm-detached-${reqId}`,
          status: outcome === "reject-once" ? "failed" : "completed",
          content: [{ type: "content", content: { type: "text", text: `perm:${outcome}` } }],
        });
        sendUpdate({
          sessionUpdate: "agent_message_chunk",
          content: {
            type: "text",
            text: outcome === "reject-once" ? `REJECTED:${approvedText}` : approvedText,
          },
        });
      }
      inflight = false;
      send({
        jsonrpc: "2.0",
        id: reqId,
        result: { stopReason: outcome === "cancelled" ? "cancelled" : "end_turn" },
      });
      return;
    }

    if (text.includes("DIRECTIVE:WAIT_FILE")) {
      const m = text.match(/DIRECTIVE:WAIT_FILE\s+(\S+)\s+(.+)/);
      const gatePath = m ? m[1] : "";
      const finalAnswer = m ? m[2].trim() : "COMPLETED_AFTER_GATE";
      sendUpdate({
        sessionUpdate: "agent_thought_chunk",
        content: { type: "text", text: "working across daemon restart..." },
      });
      const waitRes = await waitForFileOrCancel(gatePath, 30000);
      if (waitRes === "cancelled") {
        inflight = false;
        send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "cancelled" } });
        return;
      }
      sendUpdate({
        sessionUpdate: "agent_message_chunk",
        content: { type: "text", text: finalAnswer },
      });
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    if (text.includes("DIRECTIVE:ANSWER_AND_LATE_REPLY")) {
      const m = text.match(/DIRECTIVE:ANSWER_AND_LATE_REPLY\s+(\d+)\s+([^\n]+?)\s+\|\|\|\s+([^\n]+)/);
      const delayMs = m ? Number(m[1]) : 300;
      const autoText = m ? m[2].trim() : "Draft auto answer";
      const lateReplyText = m ? m[3].trim() : "Final explicit reply";
      const idM = text.match(/\[pat&mat (?:ask|send) ([^\]]+)\]/);
      sendUpdate({
        sessionUpdate: "agent_thought_chunk",
        content: { type: "text", text: "drafting auto answer..." },
      });
      sendUpdate({
        sessionUpdate: "agent_message_chunk",
        content: { type: "text", text: autoText },
      });
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      if (idM && mcpClient) {
        const askId = idM[1].trim();
        setTimeout(() => {
          void mcpClient.callTool("reply", { re: askId, body: lateReplyText }).catch(() => {});
        }, delayMs);
      }
      return;
    }

    if (text.includes("DIRECTIVE:ANSWER ")) {
      const m = text.match(/DIRECTIVE:ANSWER\s+([^\n]+)/);
      const ans = m ? m[1].trim() : "DIRECTIVE_ANSWER_OK";
      sendUpdate({
        sessionUpdate: "agent_thought_chunk",
        content: { type: "text", text: "reasoning step (must not leak)" },
      });
      sendUpdate({
        sessionUpdate: "agent_message_chunk",
        content: { type: "text", text: "interim narration before tool call (must not leak)" },
      });
      sendUpdate({
        sessionUpdate: "tool_call",
        toolCallId: `tc-work-${reqId}`,
        title: "inspect",
        kind: "other",
        status: "in_progress",
      });
      sendUpdate({
        sessionUpdate: "tool_call_update",
        toolCallId: `tc-work-${reqId}`,
        status: "completed",
        content: [{ type: "content", content: { type: "text", text: "raw tool stdout" } }],
      });
      sendUpdate({
        sessionUpdate: "agent_message_chunk",
        content: { type: "text", text: ans },
      });
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    if (text.includes("DIRECTIVE:NO_OUTPUT")) {
      sendUpdate({
        sessionUpdate: "agent_thought_chunk",
        content: { type: "text", text: "completed silently with no assistant text" },
      });
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    if (text.includes("DIRECTIVE:ERROR")) {
      const m = text.match(/DIRECTIVE:ERROR\s+([^\n]+)/);
      const errMsg = m ? m[1].trim() : "simulated model backend failure";
      sendUpdate({
        sessionUpdate: "agent_thought_chunk",
        content: { type: "text", text: "encountered backend error" },
      });
      inflight = false;
      send({
        jsonrpc: "2.0",
        id: reqId,
        error: { code: -32000, message: errMsg },
      });
      return;
    }

    if (text.includes("DIRECTIVE:CLARIFY")) {
      const m = text.match(/DIRECTIVE:CLARIFY\s+([^\n]+)/);
      const q = m ? m[1].trim() : "Clarification needed: which target environment should I update?";
      sendUpdate({
        sessionUpdate: "agent_message_chunk",
        content: { type: "text", text: q },
      });
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    const steerHeader = text.match(/\[pat&mat steer ([^\]]+)\]/);
    if (steerHeader) {
      const askId = steerHeader[1].trim();
      const bodyM = text.match(/STEER_REPLY:([^\n]+)/);
      const replyBody = bodyM ? bodyM[1].trim() : `Steered answer for ${askId}`;
      sendUpdate({
        sessionUpdate: "agent_thought_chunk",
        content: { type: "text", text: `Applying steer for ${askId}` },
      });
      const { text: out } = await runToolWithUpdates(`tc-steer-${reqId}`, "reply", {
        re: askId,
        body: replyBody,
      });
      sendUpdate({
        sessionUpdate: "agent_message_chunk",
        content: { type: "text", text: `STEERED ${askId}: ${out}\n` },
      });
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    if (text.includes("DIRECTIVE:AWAIT_STEER")) {
      // Complete initial turn with no explicit reply & no final text or clarification so parent can steer.
      sendUpdate({
        sessionUpdate: "agent_thought_chunk",
        content: { type: "text", text: "awaiting steer instructions..." },
      });
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    if (text.includes("DIRECTIVE:SLOW")) {
      const m = text.match(/DIRECTIVE:SLOW\s+(\d+)/);
      const ms = m ? Number(m[1]) : 1500;
      sendUpdate({
        sessionUpdate: "agent_message_chunk",
        content: { type: "text", text: "working..." },
      });
      const cancelled = await sleepCancellable(ms);
      inflight = false;
      send({
        jsonrpc: "2.0",
        id: reqId,
        result: { stopReason: cancelled ? "cancelled" : "end_turn" },
      });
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

    // Explicit test ask directive with post-ask busy hold:
    // `DIRECTIVE:ASK_THEN_HOLD ms=<n> to=<t> subject=<s> body=<b>`
    if (text.includes("DIRECTIVE:ASK_THEN_HOLD")) {
      const msM = text.match(/ms=(\d+)/);
      const toM = text.match(/to=([^\s]+)/);
      const subjM = text.match(/subject=([^\s]+)/);
      const bodyM = text.match(/body=(.+)$/);
      const holdMs = msM ? Number(msM[1]) : 1000;
      if (toM && bodyM) {
        const { text: out } = await runToolWithUpdates(`tc-ask-${reqId}`, "ask", {
          to: toM[1],
          subject: subjM ? subjM[1] : "hold-subject",
          body: bodyM[1].trim(),
        });
        sendUpdate({
          sessionUpdate: "agent_message_chunk",
          content: { type: "text", text: `ASK_RESULT:\n${out}\n` },
        });
      }
      // Keep the requester's ACP turn in flight for `holdMs` AFTER `ask` returns!
      await sleep(holdMs);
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
          wait_seconds: 0,
        });
        sendUpdate({
          sessionUpdate: "agent_message_chunk",
          content: { type: "text", text: `ASK_RESULT:\n${out}\n` },
        });
      }
      const fakeMode = readMockControl("FAKE_ACP_MODE", "fake_acp_mode");
      const holdRaw = readMockControl("FAKE_ACP_HOLD_MS", "fake_acp_hold_ms");
      if (fakeMode === "slow_requester_after_ask" && text.includes("Patmat selftest S1")) {
        const holdMs = holdRaw ? Number(holdRaw) : 16000;
        await sleep(holdMs);
      } else if (fakeMode === "slow_s2_turn" && text.includes("Patmat selftest S2")) {
        const holdMs = holdRaw ? Number(holdRaw) : 1200;
        await sleep(holdMs);
      }
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    // Event 2 independent client re-query prompt (ruling #106 P0 & #205 B4): call MCP `get_result`.
    const rqMatch = text.match(/Independent re-query ([A-Za-z0-9_-]+)/);
    if (rqMatch) {
      const rqNonce = rqMatch[1];
      const idM = text.match(/id="([^"]+)"/);
      const fakeMode = readMockControl("FAKE_ACP_MODE", "fake_acp_mode");
      if (idM) {
        const askId = idM[1];
        if (fakeMode === "forge_event2_text") {
          // Negative test: print forged REQUERY_OK text WITHOUT calling MCP `get_result`!
          const forgedTok = readMockControl("FAKE_FORGED_TOKEN", "fake_forged_token") || "PM1R-forged";
          sendUpdate({
            sessionUpdate: "agent_message_chunk",
            content: {
              type: "text",
              text: `REQUERY_OK ${rqNonce} ${askId} ${forgedTok} unverified\n`,
            },
          });
        } else if (fakeMode === "echo_event2_prompt") {
          // Negative test: merely echo the prompt template!
          sendUpdate({
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: `ECHO: ${text}\n` },
          });
        } else if (fakeMode === "skip_event2_tool") {
          // Negative test: skip calling `get_result` in Event 2 (only historical Event 1 tool_call exists).
          sendUpdate({
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: `SKIPPED_TOOL ${rqNonce} ${askId}\n` },
          });
        } else if (fakeMode === "event2_tool_failed") {
          // Negative test: emit `tool_call` + failed `tool_call_update`.
          sendUpdate({
            sessionUpdate: "tool_call",
            toolCallId: `tc-requery-${reqId}`,
            title: "mcp__patmat__get_result",
            kind: "other",
            status: "in_progress",
            rawInput: { id: askId, wait_seconds: 0 },
          });
          sendUpdate({
            sessionUpdate: "tool_call_update",
            toolCallId: `tc-requery-${reqId}`,
            status: "failed",
            content: [{ type: "content", content: { type: "text", text: "error" } }],
          });
          sendUpdate({
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: `REQUERY_FAILED ${rqNonce} ${askId}\n` },
          });
        } else {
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

    // S3 Stage C / S4 Stage 2 explicit release prompt: reply to the previously held ask ID!
    if (text.includes("Selftest S3-A RELEASE") || text.includes("Selftest S4-RELEASE")) {
      const idM = text.match(/ask ID\s+([A-Za-z0-9_-]+)/);
      const tokM = text.match(/(PM1R-[A-Za-z0-9_-]+)/);
      const releaseId = idM ? idM[1] : heldS3AskId;
      if (releaseId && tokM) {
        sendUpdate({
          sessionUpdate: "agent_thought_chunk",
          content: { type: "text", text: `Releasing held ask ${releaseId}` },
        });
        const { text: out } = await runToolWithUpdates(`tc-release-${reqId}`, "reply", {
          re: releaseId,
          body: `Ack ${tokM[1]}`,
        });
        sendUpdate({
          sessionUpdate: "agent_message_chunk",
          content: { type: "text", text: `RELEASED ${releaseId}: ${out}\n` },
        });
      }
      inflight = false;
      send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
      return;
    }

    // Incoming `[pat&mat ask <id>]` envelope -> honor S3-A HOLD / S4-HOLD or call real MCP `reply`!
    const askHeader = text.match(/\[pat&mat ask ([^\]]+)\]/);
    if (askHeader) {
      const askId = askHeader[1].trim();
      if (text.includes("Selftest S3-A HOLD") || text.includes("Selftest S4-HOLD")) {
        heldS3AskId = askId;
        const markerM = text.match(/(PM1-[A-Za-z0-9_-]+)/);
        const fakeMode = readMockControl("FAKE_ACP_MODE", "fake_acp_mode");
        const isS4Hold = text.includes("Selftest S4-HOLD");
        if (
          (!isS4Hold && fakeMode === "s3_early_reply") ||
          (isS4Hold && fakeMode === "s4_early_reply")
        ) {
          const { text: out } = await runToolWithUpdates(`tc-early-${reqId}`, "reply", {
            re: askId,
            body: `Premature early reply ${askId}`,
          });
          sendUpdate({
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: `EARLY_REPLIED ${askId}: ${out}\n` },
          });
        } else {
          sendUpdate({
            sessionUpdate: "agent_message_chunk",
            content: {
              type: "text",
              text: `HOLD_ACK ${askId} ${markerM ? markerM[1] : ""}\n`,
            },
          });
        }
        inflight = false;
        send({ jsonrpc: "2.0", id: reqId, result: { stopReason: "end_turn" } });
        return;
      }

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
        // Emit initial thought update; for S4 delay 260ms so the 80ms waiter cancel always happens
        // strictly before `reply.saved_at` (#205 B3).
        sendUpdate({
          sessionUpdate: "agent_thought_chunk",
          content: { type: "text", text: `Preparing reply for ${askId}` },
        });
        await sleep(text.includes("Selftest S4") ? 260 : 60);
        const { text: out } = await runToolWithUpdates(`tc-reply-${reqId}`, "reply", {
          re: askId,
          body: replyBody,
        });
        sendUpdate({
          sessionUpdate: "agent_message_chunk",
          content: { type: "text", text: `REPLIED ${askId}: ${out}\n` },
        });
        if (
          text.includes("Selftest S3-B") &&
          readMockControl("FAKE_ACP_MODE", "fake_acp_mode") === "s3_busy_release"
        ) {
          await sleep(250);
        }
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
    const rawOutcome = msg?.result?.outcome;
    const outcome =
      rawOutcome?.outcome === "selected" && rawOutcome?.optionId
        ? rawOutcome.optionId
        : rawOutcome?.outcome || rawOutcome?.optionId || "unknown";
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
      let configOptions = [];
      const cfgOverride = readMockControl(
        "FAKE_ACP_CONFIG_OPTIONS",
        "fake_acp_config_options.json"
      );
      if (cfgOverride) {
        configOptions = JSON.parse(cfgOverride);
      } else if (inMemoryCredKeys.includes("deepseek-account-platform/default")) {
        configOptions = [
          {
            id: "model",
            name: "Model",
            category: "model",
            type: "select",
            currentValue: currentModelValue,
            options: [
              {
                group: "deepseek-official",
                name: "DeepSeek",
                options: [
                  {
                    value: JSON.stringify(["deepseek-official", "deepseek-v4-flash"]),
                    name: "deepseek-v4-flash",
                  },
                ],
              },
              {
                group: "deepseek-account",
                name: "DeepSeek Account",
                options: [
                  {
                    value: JSON.stringify(["deepseek-account", "deepseek-pro"]),
                    name: "DeepSeek Pro",
                  },
                  {
                    value: JSON.stringify(["deepseek-account", "deepseek-v4-flash"]),
                    name: "DeepSeek V4 Flash",
                  },
                  {
                    value: JSON.stringify(["deepseek-account", "deepseek-flash"]),
                    name: "DeepSeek Flash",
                  },
                ],
              },
            ],
          },
        ];
      }
      send({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          sessionId,
          configOptions,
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

  if (msg.method === "session/set_config_option") {
    const { configId, value } = msg.params || {};
    logEvent({ event: "set_config_option", sessionId, configId, value });
    const setMode = readMockControl(
      "FAKE_ACP_SET_CONFIG_MODE",
      "fake_acp_set_config_mode"
    );
    if (setMode === "error") {
      send({
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32602, message: "simulated set_config_option rejection" },
      });
      return;
    }
    const returnedValue =
      setMode === "wrong_current_value"
        ? JSON.stringify(["deepseek-official", "deepseek-v4-flash"])
        : value;
    currentModelValue = returnedValue;
    send({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        configOptions: [
          {
            id: configId || "model",
            name: "Model",
            category: "model",
            type: "select",
            currentValue: returnedValue,
            options: [],
          },
        ],
      },
    });
    return;
  }

  if (msg.method === "session/prompt") {
    void handlePrompt(msg.id, msg.params || {});
    return;
  }

  if (msg.method === "session/cancel") {
    logEvent({ event: "session_cancel", sessionId });
    if (pendingPermResolve) {
      const resolve = pendingPermResolve;
      pendingPermResolve = null;
      resolve("cancelled");
    }
    if (cancelCurrentTurn) {
      const cancel = cancelCurrentTurn;
      cancelCurrentTurn = null;
      cancel();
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
