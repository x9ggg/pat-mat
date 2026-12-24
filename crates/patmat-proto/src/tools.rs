//! Shared tool registry for ordinary MCP (rulings Q20, Q28, and board #25).
//!
//! Both `patmat-rs mcp` (and any transitional shim) and the contract tests derive tool schemas from
//! this single source of truth so Bash and Rust never drift.

use patmat_core::projection::{PEEK_DEFAULT_LINES, PEEK_MAX_LINES, PEEK_MIN_LINES};
use patmat_core::spawn::{SPAWN_KIND_ALIASES, SPAWNABLE_KINDS};
use serde_json::{Value, json};

/// Regex for agent full names (`NAME_RE` in baseline `scripts/patmat`).
pub const FULL_NAME_PATTERN: &str = "^[a-z][a-z0-9_-]{0,31}$";

/// Maximum display columns for `--name` / short label.
pub const MAX_DISPLAY_COLS: usize = patmat_core::spawn::MAX_DISPLAY_COLS;

/// Returns the ordered list of spawnable kind strings (canonical + aliases) for the MCP `spawn`
/// enum. Sourced directly from `patmat-core::spawn` (keeps `dsh` excluded per Q25).
pub fn spawn_kind_enum() -> Vec<&'static str> {
    // Preserve baseline ordering: claude, claude-code, codex, gemini, grok, kimi, agy,
    // antigravity, antigravity-cli, pi, ...
    let mut out = Vec::with_capacity(SPAWNABLE_KINDS.len() + SPAWN_KIND_ALIASES.len());
    for &kind in SPAWNABLE_KINDS {
        out.push(kind);
        for &(alias, target) in SPAWN_KIND_ALIASES {
            if target == kind {
                out.push(alias);
            }
        }
    }
    out
}

/// Ordinary in-host MCP tools (Phase 1 9 tools + Phase 2 #21 `me`, #23 `list_presets`, #28 `peek`,
/// #29 `steer`/`stop`, #30 `answer`, and Phase 3 #40 `cancel_task` = 16 tools).
pub fn ordinary_mcp_tools() -> Value {
    let kinds: Vec<Value> = spawn_kind_enum().into_iter().map(Value::from).collect();
    json!([
        {
            "name": "me",
            "description": "Inspect your own verified agent identity, card completeness, workspace session, role type (main/sub-agent), and active sub-agents (strictly read-only, zero side effects).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        },
        {
            "name": "who",
            "description": "List or search online agents in this workspace session by name, short label, session, directory, role, or current task.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "json": {
                        "type": "boolean",
                        "description": "Return raw JSON including pane_id."
                    },
                    "query": {
                        "type": "string",
                        "description": "Optional search terms (space-separated) matched across name, label, session, directory, role, and doing."
                    },
                    "scope": {
                        "type": "string",
                        "enum": ["all", "peers", "mine"],
                        "default": "all",
                        "description": "Filter roster visibility: all (default), peers (other Main Agents), or mine (sub-agents you started)."
                    },
                    "peers": {
                        "type": "boolean",
                        "default": false,
                        "description": "Shorthand for scope=\"peers\" (list other Main Agents only)."
                    },
                    "mine": {
                        "type": "boolean",
                        "default": false,
                        "description": "Shorthand for scope=\"mine\" (list sub-agents you started)."
                    },
                    "orphans": {
                        "type": "boolean",
                        "default": false,
                        "description": "List unreleased orphan/failed spawn reservations and remaining sub-agent concurrency capacity (never auto-kills terminals)."
                    }
                }
            }
        },
        {
            "name": "card",
            "description": "Post or update your roster card. Write name, role, doing in the user's language. Main Agents can optionally pass remember or forget to manage the long-term card for this project/worktree/CLI.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "name": {
                        "type": "string",
                        "maxLength": MAX_DISPLAY_COLS,
                        "description": "User-facing label (<=12 display cols)."
                    },
                    "full_name": {
                        "type": "string",
                        "pattern": FULL_NAME_PATTERN,
                        "maxLength": 32,
                        "description": "Agent address; derived from project dir when omitted."
                    },
                    "role": {
                        "type": "string",
                        "description": "What you own (key point in first ~20 cols)."
                    },
                    "doing": {
                        "type": "string",
                        "description": "Current task (empty clears it)."
                    },
                    "remember": {
                        "type": "boolean",
                        "default": false,
                        "description": "Main Agent only: explicitly save full_name, name, and role as the long-term card for this project, worktree, and CLI (never saves doing; forbidden for sub-agents)."
                    },
                    "forget": {
                        "type": "boolean",
                        "default": false,
                        "description": "Main Agent only: clear the saved long-term card for this project, worktree, and CLI (forbidden for sub-agents)."
                    }
                }
            }
        },
        {
            "name": "ask",
            "description": "Send a question or work request; async by default (returns ask id; reply arrives later as [pat&mat reply <id>]), or optionally wait up to wait_seconds for the final reply.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["to", "body"],
                "properties": {
                    "to": {
                        "type": "string",
                        "description": "Target full name, label, or pane id."
                    },
                    "subject": {
                        "type": "string"
                    },
                    "body": {
                        "type": "string",
                        "description": "Self-contained Markdown in user's language: goal, context (paths/errors/facts), boundary (read-only vs allowed edits), and expected return."
                    },
                    "wait_seconds": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 3600,
                        "default": 0,
                        "description": "Optional bounded wait in seconds for the final reply (0 = async default, max 3600)."
                    },
                    "replace": {
                        "type": "boolean",
                        "default": false,
                        "description": "Explicitly replace your existing unstarted queued ask or tell to this target (never auto-replaces without replace=true)."
                    },
                    "replace_id": {
                        "type": "string",
                        "pattern": "^\\S+$",
                        "maxLength": 128,
                        "description": "Optional specific pending message id to replace (implies replace=true; fails if that id already started delivery or changed)."
                    }
                }
            }
        },
        {
            "name": "reply",
            "description": "Deliver the final result (or refusal) of an ask back to the asker.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["re", "body"],
                "properties": {
                    "re": {
                        "type": "string",
                        "pattern": "^\\S+$",
                        "maxLength": 128,
                        "description": "Ask id from the ask header."
                    },
                    "to": {
                        "type": "string",
                        "description": "Optional legacy reply address from the ask footer (verified against the original asker)."
                    },
                    "body": {
                        "type": "string",
                        "description": "Outcome first, then evidence (paths, diffs, checks) and open risks/blockers."
                    },
                    "refuse": {
                        "type": "boolean",
                        "default": false,
                        "description": "Mark this final reply as an explicit refusal."
                    }
                }
            }
        },
        {
            "name": "get_result",
            "description": "Query the current or historical status and final reply of an ask by id, operation_id, or parent-owned sub-agent child (+ optional turn), with optional bounded waiting.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "id": {
                        "type": "string",
                        "pattern": "^\\S+$",
                        "maxLength": 128,
                        "description": "Original ask id returned by ask or spawn."
                    },
                    "operation_id": {
                        "type": "string",
                        "pattern": "^op_[0-9a-f]{32}$",
                        "description": "Client operation_id (for ask or spawn) when the ask id was not received due to an interrupted request."
                    },
                    "child": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Sub-agent full name, full_name@pane, pane id, or instance_id (parent-owned only) to query a managed turn."
                    },
                    "turn": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional 1-based managed turn number for child (defaults to latest turn when omitted)."
                    },
                    "wait_seconds": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 3600,
                        "default": 0,
                        "description": "Optional bounded wait in seconds for the final reply (0 = immediate read, max 3600)."
                    }
                }
            }
        },
        {
            "name": "tell",
            "description": "Send a one-way notice; no reply expected.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["to", "body"],
                "properties": {
                    "to": {
                        "type": "string",
                        "description": "Target full name, label, or pane id."
                    },
                    "body": {
                        "type": "string"
                    },
                    "replace": {
                        "type": "boolean",
                        "default": false,
                        "description": "Explicitly replace your existing unstarted queued ask or tell to this target (never auto-replaces without replace=true)."
                    },
                    "replace_id": {
                        "type": "string",
                        "pattern": "^\\S+$",
                        "maxLength": 128,
                        "description": "Optional specific pending message id to replace (implies replace=true; fails if that id already started delivery or changed)."
                    }
                }
            }
        },
        {
            "name": "cancel_task",
            "description": "Cancel one of your own unstarted queued ask or tell messages by id or operation_id before host delivery starts. Cannot cancel another sender's tasks or items that have already started delivery.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "id": {
                        "type": "string",
                        "pattern": "^\\S+$",
                        "maxLength": 128,
                        "description": "Original message/ask id to cancel (mutually exclusive with operation_id)."
                    },
                    "operation_id": {
                        "type": "string",
                        "pattern": "^op_[0-9a-f]{32}$",
                        "description": "Original operation_id to cancel (mutually exclusive with id)."
                    }
                }
            }
        },
        {
            "name": "spawn",
            "description": "Start another CLI as a sub-agent (directly via kind or using a named sub-agent preset), optionally dispatching an initial prompt as managed turn 1 (async by default, or bounded wait via wait_seconds).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": kinds,
                        "description": "Coding agent CLI to start (required unless preset provides a default kind; overrides preset kind when both are given)."
                    },
                    "preset": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64,
                        "description": "Named sub-agent preset (built-in: review, implement; or user preset from ~/.config/patmat/config.toml)."
                    },
                    "name": {
                        "type": "string",
                        "maxLength": MAX_DISPLAY_COLS,
                        "description": "User-facing label (<=12 display cols)."
                    },
                    "full_name": {
                        "type": "string",
                        "pattern": FULL_NAME_PATTERN,
                        "maxLength": 32,
                        "description": "Agent address; derived from yours when omitted."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Working directory; yours when omitted."
                    },
                    "role": {
                        "type": "string",
                        "description": "What it owns."
                    },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Extra CLI flags (e.g. model choice; merged after preset flags and checked against the preset safety baseline)."
                    },
                    "prompt": {
                        "type": "string",
                        "description": "Optional self-contained initial task prompt delivered as managed turn 1 after startup."
                    },
                    "subject": {
                        "type": "string",
                        "description": "Optional single-line subject for the initial prompt (turn 1)."
                    },
                    "no_prompt": {
                        "type": "boolean",
                        "default": false,
                        "description": "Explicitly start the sub-agent without dispatching an initial prompt."
                    },
                    "wait_seconds": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 3600,
                        "default": 0,
                        "description": "Optional bounded wait in seconds for the turn-1 reply when prompt is provided (0 = async default, max 3600)."
                    }
                }
            }
        },
        {
            "name": "steer",
            "description": "Send supplementary guidance to your own sub-agent during its open managed turn (active or awaiting_reply), continuing the same ask_id and turn. Truthfully reports injected, queued, unsupported, or unknown.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["child", "body"],
                "properties": {
                    "child": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Sub-agent full name, full_name@pane, pane id, or instance_id (parent-owned only)."
                    },
                    "body": {
                        "type": "string",
                        "description": "Supplementary instruction text in the user's language."
                    },
                    "turn": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional expected 1-based managed turn number to prevent steering a different turn."
                    }
                }
            }
        },
        {
            "name": "stop",
            "description": "Safely interrupt your own sub-agent's current managed turn while keeping its session alive (transitions to stopping before confirming stopped -> interrupted, or unknown on timeout; pass turn + abandon=true to explicitly record abandoned).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["child"],
                "properties": {
                    "child": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Sub-agent full name, full_name@pane, pane id, or instance_id (parent-owned only)."
                    },
                    "turn": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional expected 1-based managed turn number (required when abandon=true; prevents late interrupts from affecting a newer turn)."
                    },
                    "abandon": {
                        "type": "boolean",
                        "default": false,
                        "description": "Explicitly close the specified turn as abandoned without claiming confirmed interruption (requires turn)."
                    },
                    "timeout_seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 30,
                        "default": 5,
                        "description": "Seconds to wait for stop confirmation (1..=30, default 5)."
                    }
                }
            }
        },
        {
            "name": "dismiss",
            "description": "Close a sub-agent you started after verifying its work, or pass reservation_id to manually release an unreleased orphan spawn reservation without killing any terminal.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "full_name": {
                        "type": "string",
                        "description": "Live sub-agent full name, label, or pane id to close (mutually exclusive with reservation_id)."
                    },
                    "reservation_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Unreleased orphan spawn reservation id (from who with orphans=true) to release quota manually without closing any host terminal (mutually exclusive with full_name)."
                    },
                    "force": {
                        "type": "boolean",
                        "description": "For full_name: close even if still working. For reservation_id: release quota even if the unverified/orphan pane is still present (never kills the pane)."
                    }
                }
            }
        },
        {
            "name": "peek",
            "description": "Read-only bounded screen preview and live progress/blocking status for a sub-agent you started (default 30 lines, max 200; screen content is never persisted).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["child"],
                "properties": {
                    "child": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Sub-agent full name, full_name@pane, unique label, pane id, or instance_id (parent-owned only)."
                    },
                    "lines": {
                        "type": "integer",
                        "minimum": PEEK_MIN_LINES,
                        "maximum": PEEK_MAX_LINES,
                        "default": PEEK_DEFAULT_LINES,
                        "description": "Maximum trailing screen lines to return (default 30, max 200)."
                    }
                }
            }
        },
        {
            "name": "answer",
            "description": "Answer a parent-answerable blocking dialog on a sub-agent you started using the one-time prompt_id from peek and either a structured choice from allowed_actions OR prompt-bounded single-line prompt_text (only when peek advertised text_input on that prompt_id). Raw keys and free-form terminal injection are forbidden; login, directory trust, and hooks stay human-handled; screen text and answer inputs are never persisted.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["child", "prompt_id"],
                "properties": {
                    "child": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Sub-agent full name, full_name@pane, unique label, pane id, or instance_id (parent-owned only)."
                    },
                    "prompt_id": {
                        "type": "string",
                        "pattern": "^prm_[0-9a-f]{32}$",
                        "description": "Short-lived one-time prompt_id issued in daemon memory by peek or a previous still_blocked answer."
                    },
                    "choice": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 32,
                        "description": "Structured action from the prompt's allowed_actions (e.g. \"1\", \"2\", \"yes\", \"no\", \"always\", \"cancel\"). Mutually exclusive with prompt_text; raw key sequences are forbidden."
                    },
                    "prompt_text": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 200,
                        "description": "Prompt-bounded single-line text without control characters, permitted ONLY when peek advertised text_input for this prompt_id. Mutually exclusive with choice; never persisted."
                    }
                }
            }
        },
        {
            "name": "doctor",
            "description": "Run layered pat&mat diagnostics (install, version, daemon, host, identity, login, management) without calling paid models.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "no_start": {
                        "type": "boolean",
                        "default": false,
                        "description": "Passive inspection: do not start the daemon or wake host services."
                    }
                }
            }
        },
        {
            "name": "list_presets",
            "description": "List and validate Main Agent and sub-agent launch presets from ~/.config/patmat/config.toml, showing purpose, permissions, cost hint, expanded args, sources, and allowed/installed/verified status.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "scope": {
                        "type": "string",
                        "enum": ["main", "sub", "all"],
                        "default": "all",
                        "description": "Filter presets by scope: main, sub, or all."
                    },
                    "validate": {
                        "type": "boolean",
                        "default": false,
                        "description": "Validate ~/.config/patmat/config.toml and report duplicate, type, or safety baseline errors."
                    }
                }
            }
        }
    ])
}

use crate::ipc::{
    DEFAULT_STOP_TIMEOUT_SECONDS, MAX_STOP_TIMEOUT_SECONDS, ManagementOperation, ManagementScope,
};

/// Metadata descriptor for each of the 13 Phase 3 management MCP tools (Issue #35; ADR 0005).
///
/// Later tickets (`#36`–`#38`, `#40`, `#42`, `#43`) flip `implemented` to `true` and add their
/// JSON Schema in `management_tool_schema_by_name` ONLY once the tool is actually implemented.
/// Unimplemented tools are NEVER advertised in `tools/list`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagementToolDescriptor {
    pub name: &'static str,
    pub operation: ManagementOperation,
    pub min_scope: ManagementScope,
    pub implemented: bool,
    pub sensitive_on_ambiguous_origin: bool,
}

/// Canonical 13-tool management catalog (ADR 0005).
///
/// Strictly enforces that ONLY implemented tools are ever advertised, while encoding the exact
/// scope tier (`LegacyBasic` vs `Full`) and ambiguous-origin confirmation policy for all 13.
pub const MANAGEMENT_TOOL_CATALOG: &[ManagementToolDescriptor] = &[
    ManagementToolDescriptor {
        name: "list_agents",
        operation: ManagementOperation::ListAgents,
        min_scope: ManagementScope::LegacyBasic,
        implemented: true,
        sensitive_on_ambiguous_origin: false,
    },
    ManagementToolDescriptor {
        name: "ask_agent",
        operation: ManagementOperation::AskAgent,
        min_scope: ManagementScope::LegacyBasic,
        implemented: true,
        sensitive_on_ambiguous_origin: false,
    },
    ManagementToolDescriptor {
        name: "get_result",
        operation: ManagementOperation::GetResult,
        min_scope: ManagementScope::LegacyBasic,
        implemented: true,
        sensitive_on_ambiguous_origin: false,
    },
    ManagementToolDescriptor {
        name: "peek_agent",
        operation: ManagementOperation::PeekAgent,
        min_scope: ManagementScope::Full,
        implemented: true,
        sensitive_on_ambiguous_origin: true,
    },
    ManagementToolDescriptor {
        name: "send_message",
        operation: ManagementOperation::SendMessage,
        min_scope: ManagementScope::Full,
        implemented: true,
        sensitive_on_ambiguous_origin: true,
    },
    ManagementToolDescriptor {
        name: "start_agent",
        operation: ManagementOperation::StartAgent,
        min_scope: ManagementScope::Full,
        implemented: true,
        sensitive_on_ambiguous_origin: true,
    },
    ManagementToolDescriptor {
        name: "interrupt_agent",
        operation: ManagementOperation::InterruptAgent,
        min_scope: ManagementScope::Full,
        implemented: true,
        sensitive_on_ambiguous_origin: true,
    },
    ManagementToolDescriptor {
        name: "answer_dialog",
        operation: ManagementOperation::AnswerDialog,
        min_scope: ManagementScope::Full,
        implemented: true,
        sensitive_on_ambiguous_origin: true,
    },
    ManagementToolDescriptor {
        name: "rename_agent",
        operation: ManagementOperation::RenameAgent,
        min_scope: ManagementScope::Full,
        implemented: true,
        sensitive_on_ambiguous_origin: true,
    },
    ManagementToolDescriptor {
        name: "close_agent",
        operation: ManagementOperation::CloseAgent,
        min_scope: ManagementScope::Full,
        implemented: true,
        sensitive_on_ambiguous_origin: true,
    },
    ManagementToolDescriptor {
        name: "list_tasks",
        operation: ManagementOperation::ListTasks,
        min_scope: ManagementScope::Full,
        implemented: true,
        sensitive_on_ambiguous_origin: false,
    },
    ManagementToolDescriptor {
        name: "cancel_task",
        operation: ManagementOperation::CancelTask,
        min_scope: ManagementScope::Full,
        implemented: true,
        sensitive_on_ambiguous_origin: true,
    },
    ManagementToolDescriptor {
        name: "resolve_delivery",
        operation: ManagementOperation::ResolveDelivery,
        min_scope: ManagementScope::Full,
        implemented: true,
        sensitive_on_ambiguous_origin: true,
    },
];

/// Look up a management tool descriptor by MCP tool name.
pub fn management_tool_descriptor(name: &str) -> Option<&'static ManagementToolDescriptor> {
    MANAGEMENT_TOOL_CATALOG.iter().find(|d| d.name == name)
}

/// Return the MCP tool names visible to `scope` given the active `MANAGEMENT_TOOL_CATALOG`
/// (never advertises unimplemented tools from later tickets).
pub fn visible_management_tool_names_for_scope(scope: ManagementScope) -> Vec<&'static str> {
    MANAGEMENT_TOOL_CATALOG
        .iter()
        .filter(|d| d.implemented && scope.allows(d.min_scope))
        .map(|d| d.name)
        .collect()
}

/// Filter `MANAGEMENT_TOOL_CATALOG` by `scope` against an explicit list of implemented tool names
/// (used by tests and downstream tickets to prove legacy vs full visibility boundaries).
pub fn visible_management_tool_names_with_implemented(
    scope: ManagementScope,
    implemented_names: &[&str],
) -> Vec<&'static str> {
    MANAGEMENT_TOOL_CATALOG
        .iter()
        .filter(|d| implemented_names.contains(&d.name) && scope.allows(d.min_scope))
        .map(|d| d.name)
        .collect()
}

/// Baseline management MCP tools (LegacyBasic 3-tool surface; rulings Q23, Issue #11 AC3).
/// Strictly exposes ONLY `list_agents`, `ask_agent`, and `get_result`.
pub fn management_mcp_tools() -> Value {
    json!([
        {
            "name": "list_agents",
            "description": "Discover live agents across local workspace sessions (herdr sessions and the Herdr app) with per-session grouping, parent-child relations, role, task, status, elapsed time, turn, and unique addresses.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        },
        {
            "name": "ask_agent",
            "description": "Ask a disambiguated live agent across local workspace sessions. Async by default (returns ask id) or optionally waits up to wait_seconds for the final reply.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["to", "body"],
                "properties": {
                    "to": {
                        "type": "string",
                        "description": "Target address: preferred instance:<instance_id>, herdr/<session>/<target>, hc/app/<target>, or a globally unique name/label when discovery is complete."
                    },
                    "subject": {
                        "type": "string",
                        "description": "Optional single-line subject (auto-summarized from body when omitted)."
                    },
                    "body": {
                        "type": "string",
                        "description": "Self-contained Markdown request in the user's language."
                    },
                    "wait_seconds": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 3600,
                        "default": 0,
                        "description": "Optional bounded wait in seconds for the final reply (0 = async default, max 3600)."
                    }
                }
            }
        },
        {
            "name": "get_result",
            "description": "Query the current or historical status and final reply of an ask by id or operation_id across sessions, with optional bounded waiting.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "id": {
                        "type": "string",
                        "pattern": "^\\S+$",
                        "maxLength": 128,
                        "description": "Original ask id returned by ask_agent."
                    },
                    "operation_id": {
                        "type": "string",
                        "pattern": "^op_[0-9a-f]{32}$",
                        "description": "Client operation_id when the ask id was not received due to an interrupted request."
                    },
                    "wait_seconds": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 3600,
                        "default": 0,
                        "description": "Optional bounded wait in seconds for the final reply (0 = immediate read, max 3600)."
                    }
                }
            }
        }
    ])
}

/// Phase 3 full-management MCP tool schemas implemented beyond the 3-tool legacy baseline
/// (`send_message` + `list_tasks` from #43, `start_agent` + `rename_agent` from #36, and
/// `cancel_task` from #40).
fn phase3_management_mcp_tools() -> Vec<Value> {
    let kinds: Vec<Value> = spawn_kind_enum().into_iter().map(Value::from).collect();
    vec![
        json!({
            "name": "peek_agent",
            "description": "Read a bounded tail of a live Main Agent or bound Sub-Agent's terminal screen across local workspace sessions. Returns current turn, status, block reason, eligible structured answer options, and a short-lived one-time prompt_id when a recognized answerable dialog is active (login, directory trust, and hooks stay human-handled). Screen text is never persisted.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["to"],
                "properties": {
                    "to": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256,
                        "description": "Target address: preferred instance:<instance_id>, herdr/<session>/<target>, hc/app/<target>, or a globally unique name/label when discovery is complete."
                    },
                    "lines": {
                        "type": "integer",
                        "minimum": PEEK_MIN_LINES,
                        "maximum": PEEK_MAX_LINES,
                        "default": PEEK_DEFAULT_LINES,
                        "description": "Maximum trailing screen lines to return (default 30, max 200)."
                    }
                }
            }
        }),
        json!({
            "name": "send_message",
            "description": "Dispatch a task message to a disambiguated Main Agent or bound Sub-Agent across local workspace sessions. Queues safely without interrupting busy parent turns; tracks Codex final output automatically (keeping explicit reply as fallback/authoritative override) and supports optional bounded wait_seconds.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["to", "body"],
                "properties": {
                    "to": {
                        "type": "string",
                        "description": "Target address: preferred instance:<instance_id>, herdr/<session>/<target>, hc/app/<target>, or a globally unique name/label when discovery is complete."
                    },
                    "subject": {
                        "type": "string",
                        "description": "Optional single-line subject (auto-summarized from body when omitted)."
                    },
                    "body": {
                        "type": "string",
                        "description": "Self-contained Markdown task instruction in the user's language."
                    },
                    "wait_seconds": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 3600,
                        "default": 0,
                        "description": "Optional bounded wait in seconds for the automatic or explicit result (0 = async default, max 3600)."
                    }
                }
            }
        }),
        json!({
            "name": "start_agent",
            "description": "Launch an independent Main Agent (never a parent's sub-agent) on a chosen host (herdr or hc), workspace session, directory, CLI kind or Main Agent preset, name, and optional first prompt. Returns operation_id, instance identity, and first-prompt progress or failure stage separately; closing the initiating client does not terminate the new Main Agent.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["host"],
                "properties": {
                    "host": {
                        "type": "string",
                        "enum": ["herdr", "hc"],
                        "description": "Target workspace host ('herdr' or 'hc'; 'dsh' is a --kind executed via ACP on herdr/hc, not a host)."
                    },
                    "session": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Target workspace session name or session_id on host (required when multiple running sessions exist on host)."
                    },
                    "cwd": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Absolute existing working directory for the new Main Agent (required unless the selected Main Agent preset sets cwd)."
                    },
                    "kind": {
                        "type": "string",
                        "enum": kinds,
                        "description": "Coding agent CLI to launch (required unless a Main Agent preset supplies a default kind; overrides preset kind when both are given)."
                    },
                    "preset": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64,
                        "description": "Main Agent preset name (scope=main: built-in 'main' or [main.presets.<name>] from config.toml; sub-agent presets are rejected)."
                    },
                    "full_name": {
                        "type": "string",
                        "pattern": FULL_NAME_PATTERN,
                        "maxLength": 32,
                        "description": "Main Agent full name / address name (validated against target host rules; auto-allocated when omitted)."
                    },
                    "name": {
                        "type": "string",
                        "maxLength": MAX_DISPLAY_COLS,
                        "description": "Optional short display label (<=12 display cols)."
                    },
                    "role": {
                        "type": "string",
                        "description": "Optional card role describing what this Main Agent owns."
                    },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional extra CLI flags (merged after preset flags and validated against the preset safety baseline)."
                    },
                    "prompt": {
                        "type": "string",
                        "description": "Optional self-contained first prompt dispatched with input protection after startup."
                    },
                    "subject": {
                        "type": "string",
                        "description": "Optional single-line subject for the first prompt."
                    },
                    "no_prompt": {
                        "type": "boolean",
                        "default": false,
                        "description": "Explicitly launch the Main Agent without sending a first prompt."
                    },
                    "wait_seconds": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 3600,
                        "default": 0,
                        "description": "Optional bounded wait in seconds for the first prompt's automatic or explicit result when prompt is provided (0 = async default, max 3600)."
                    }
                }
            }
        }),
        json!({
            "name": "interrupt_agent",
            "description": "Interrupt ONLY the targeted live agent instance and turn while preserving its session. Reports whether stop was confirmed (interrupted, exited, already_closed, abandoned, or unknown). Late or mismatched turn interrupts never harm a newer turn.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["to"],
                "properties": {
                    "to": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256,
                        "description": "Target address: preferred instance:<instance_id>, herdr/<session>/<target>, hc/app/<target>, or a globally unique name/label when discovery is complete."
                    },
                    "turn": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional expected turn number (managed turn for sub-agents; host turn/sequence for Main Agents). Refuses to interrupt if the target moved to another turn."
                    },
                    "ask_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Optional expected ask/task ID to guard against interrupting a different or newer turn."
                    },
                    "abandon": {
                        "type": "boolean",
                        "default": false,
                        "description": "Explicitly close a turn stuck in stopping or awaiting_reply as abandoned (requires turn or ask_id; never fakes interrupted)."
                    },
                    "timeout_seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_STOP_TIMEOUT_SECONDS,
                        "default": DEFAULT_STOP_TIMEOUT_SECONDS,
                        "description": "Seconds to wait for stop confirmation (default 5, max 30)."
                    }
                }
            }
        }),
        json!({
            "name": "answer_dialog",
            "description": "Answer a recognized blocking dialog on a live Main Agent or bound Sub-Agent using a short-lived one-time prompt_id from peek_agent and either a structured choice from allowed_actions OR prompt-bounded single-line prompt_text (only when peek_agent advertised text_input on that prompt_id). Reads back real state (unblocked, still_blocked, or unknown). Arbitrary keys and free-form terminal injection are forbidden; login, directory trust, and hooks stay human-handled; screen text and answer inputs are never persisted.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["to", "prompt_id"],
                "properties": {
                    "to": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256,
                        "description": "Target address: preferred instance:<instance_id>, herdr/<session>/<target>, hc/app/<target>, or a globally unique name/label when discovery is complete."
                    },
                    "prompt_id": {
                        "type": "string",
                        "pattern": "^prm_[0-9a-f]{32}$",
                        "description": "Short-lived one-time prompt_id issued in daemon memory by peek_agent or a previous still_blocked answer_dialog."
                    },
                    "choice": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 32,
                        "description": "Structured action from the prompt's allowed_actions (e.g. \"1\", \"2\", \"yes\", \"no\", \"always\", \"cancel\"). Mutually exclusive with prompt_text."
                    },
                    "prompt_text": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 200,
                        "description": "Prompt-bounded single-line text without control characters, permitted ONLY when peek_agent advertised text_input for this prompt_id. Mutually exclusive with choice; never persisted."
                    }
                }
            }
        }),
        json!({
            "name": "rename_agent",
            "description": "Safely rename a live Main Agent (sub-agents are rejected). Preserves instance_id, parent-child ownership of active sub-agents, pending delivery queue items, open asks, and reply paths; rejects same-name conflicts and stale instances. Does not modify long-term cards (explicit card --remember is still required).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["to", "full_name"],
                "properties": {
                    "to": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256,
                        "description": "Target Main Agent selector: preferred instance:<instance_id>, herdr/<session>/<target>, hc/app/<target>, or a globally unique live name/label."
                    },
                    "full_name": {
                        "type": "string",
                        "pattern": FULL_NAME_PATTERN,
                        "maxLength": 32,
                        "description": "New full name for the Main Agent (validated against target host rules; must not collide with another live agent in the same session)."
                    },
                    "name": {
                        "type": "string",
                        "maxLength": MAX_DISPLAY_COLS,
                        "description": "Optional new short display label (<=12 display cols). Defaults to display-width-safe truncation of full_name."
                    }
                }
            }
        }),
        json!({
            "name": "close_agent",
            "description": "Safely close a live Main Agent (cleaning up its actual owned sub-agents while preserving independent colleagues) or a bound Sub-Agent across local workspace sessions. Closes directly ONLY when confirmed idle with zero running turns, zero pending queue items, zero unsent draft, and zero working/impacted sub-agents. Otherwise returns the zero-draft-leak impact scope and a short-lived confirm_snapshot_id; pass force=true together with confirm_snapshot_id to execute after re-verifying that target instance, turns, and impact scope have not changed.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["to"],
                "properties": {
                    "to": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256,
                        "description": "Target address: preferred instance:<instance_id>, herdr/<session>/<target>, hc/app/<target>, or a globally unique name/label when discovery is complete."
                    },
                    "force": {
                        "type": "boolean",
                        "default": false,
                        "description": "Explicitly force close when impact exists or idle cannot be verified (must be paired with confirm_snapshot_id from the impact preview; never bypasses auth, scope, stale-instance, or ownership checks)."
                    },
                    "confirm_snapshot_id": {
                        "type": "string",
                        "pattern": "^cls_[0-9a-f]{32}$",
                        "description": "Short-lived RAM-only snapshot token (cls_<32 hex>) returned by a prior close_agent impact preview. Re-verified against live state right before closing; requires force=true."
                    }
                }
            }
        }),
        json!({
            "name": "list_tasks",
            "description": "Recover in-flight and historical management delegations, parent-child turns, and peer asks within caller scope. Returns summary rows by default (origin, target, id, status, timestamps, elapsed); fetch full bodies on demand with get_result.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "project": {
                        "type": "string",
                        "description": "Optional project/working-directory substring filter."
                    },
                    "agent": {
                        "type": "string",
                        "description": "Optional agent filter matching target or origin address, name, pane, or instance_id."
                    },
                    "status": {
                        "type": "string",
                        "description": "Optional status filter (e.g. in_flight, historical, queued, running, awaiting_reply, blocked, completed, clarification, no_output, refused, failed, interrupted, exited, abandoned, delivery_unknown)."
                    },
                    "kind": {
                        "type": "string",
                        "enum": ["management", "parent_child", "peer", "peer_ask", "parent_spawn_prompt", "parent_child_ask", "management_ask", "management_send"],
                        "description": "Optional task category or exact task_kind filter."
                    },
                    "since_ms": {
                        "type": "integer",
                        "description": "Optional inclusive lower bound timestamp in UTC milliseconds."
                    },
                    "until_ms": {
                        "type": "integer",
                        "description": "Optional inclusive upper bound timestamp in UTC milliseconds."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 500,
                        "default": 50,
                        "description": "Maximum number of summary rows to return (default 50, max 500)."
                    }
                }
            }
        }),
        json!({
            "name": "cancel_task",
            "description": "Cancel any unstarted queued task across workspace sessions by message/ask id or operation_id before host delivery starts. Refuses tasks that have already started delivery, have unknown outcome, or are running (use interrupt_agent instead).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "id": {
                        "type": "string",
                        "pattern": "^\\S+$",
                        "maxLength": 128,
                        "description": "Original task/message id to cancel (mutually exclusive with operation_id)."
                    },
                    "operation_id": {
                        "type": "string",
                        "pattern": "^op_[0-9a-f]{32}$",
                        "description": "Original operation_id to cancel (mutually exclusive with id)."
                    }
                }
            }
        }),
        json!({
            "name": "resolve_delivery",
            "description": "Resolve a paused delivery_unknown item after automatic verification by original instance, input marker, and turn. Full management only (blocked for ordinary agents, legacy pairings, and private relay). Supports confirm_received (keep tracking original without fabricating host receipt), abandon (continue subsequent queue), or redispatch (only after verifying non-receipt AND explicit user confirmation, creating a linked new ID ahead of dependent subsequent items).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["action"],
                "properties": {
                    "id": {
                        "type": "string",
                        "pattern": "^\\S+$",
                        "maxLength": 128,
                        "description": "Original delivery_unknown message/ask id (mutually exclusive with operation_id)."
                    },
                    "operation_id": {
                        "type": "string",
                        "pattern": "^op_[0-9a-f]{32}$",
                        "description": "Original operation_id of the delivery_unknown item (mutually exclusive with id)."
                    },
                    "action": {
                        "type": "string",
                        "enum": ["confirm_received", "abandon", "redispatch"],
                        "description": "Human resolution decision: confirm_received, abandon, or redispatch."
                    },
                    "confirm_not_received": {
                        "type": "boolean",
                        "default": false,
                        "description": "Required true for redispatch: explicitly confirms the original target was verified not to have received the message."
                    },
                    "user_confirmed": {
                        "type": "boolean",
                        "default": false,
                        "description": "Required true for redispatch: explicit user confirmation to generate a linked new ID and re-dispatch."
                    },
                    "note": {
                        "type": "string",
                        "maxLength": 256,
                        "description": "Optional single-line audit note recorded separately from host delivery evidence."
                    }
                }
            }
        }),
    ]
}

/// Management MCP tools filtered by `scope` and currently implemented status (Issue #35, #40, #43; ADR 0005).
/// Unimplemented tools from later Phase 3 tickets are NEVER advertised.
pub fn management_mcp_tools_for_scope(scope: ManagementScope) -> Value {
    let visible = visible_management_tool_names_for_scope(scope);
    let mut all_schemas = management_mcp_tools()
        .as_array()
        .cloned()
        .unwrap_or_default();
    all_schemas.extend(phase3_management_mcp_tools());
    let tools: Vec<Value> = visible
        .into_iter()
        .filter_map(|name| {
            all_schemas
                .iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some(name))
                .cloned()
        })
        .collect();
    Value::Array(tools)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_tools_include_me_list_presets_peek_answer_doctor_get_result_and_exclude_dsh() {
        let tools = ordinary_mcp_tools();
        let arr = tools.as_array().unwrap();
        assert_eq!(arr.len(), 16);
        let cancel_task = arr.iter().find(|t| t["name"] == "cancel_task").unwrap();
        assert_eq!(cancel_task["inputSchema"]["additionalProperties"], false);
        assert_eq!(
            cancel_task["inputSchema"]["properties"]["id"]["type"],
            "string"
        );
        assert_eq!(
            cancel_task["inputSchema"]["properties"]["operation_id"]["type"],
            "string"
        );
        let tell = arr.iter().find(|t| t["name"] == "tell").unwrap();
        assert_eq!(
            tell["inputSchema"]["properties"]["replace"]["type"],
            "boolean"
        );
        assert_eq!(
            tell["inputSchema"]["properties"]["replace_id"]["type"],
            "string"
        );
        let steer = arr.iter().find(|t| t["name"] == "steer").unwrap();
        assert_eq!(steer["inputSchema"]["additionalProperties"], false);
        assert_eq!(steer["inputSchema"]["required"], json!(["child", "body"]));
        assert_eq!(
            steer["inputSchema"]["properties"]["child"]["type"],
            "string"
        );
        assert_eq!(steer["inputSchema"]["properties"]["body"]["type"], "string");
        assert_eq!(
            steer["inputSchema"]["properties"]["turn"]["type"],
            "integer"
        );
        let stop = arr.iter().find(|t| t["name"] == "stop").unwrap();
        assert_eq!(stop["inputSchema"]["additionalProperties"], false);
        assert_eq!(stop["inputSchema"]["required"], json!(["child"]));
        assert_eq!(stop["inputSchema"]["properties"]["child"]["type"], "string");
        assert_eq!(stop["inputSchema"]["properties"]["turn"]["type"], "integer");
        assert_eq!(
            stop["inputSchema"]["properties"]["abandon"]["type"],
            "boolean"
        );
        assert_eq!(
            stop["inputSchema"]["properties"]["timeout_seconds"]["type"],
            "integer"
        );
        let me = arr.iter().find(|t| t["name"] == "me").unwrap();
        assert_eq!(me["inputSchema"]["additionalProperties"], false);
        assert_eq!(me["inputSchema"]["properties"], json!({}));
        let who = arr.iter().find(|t| t["name"] == "who").unwrap();
        assert_eq!(who["inputSchema"]["properties"]["query"]["type"], "string");
        assert_eq!(
            who["inputSchema"]["properties"]["scope"]["enum"],
            json!(["all", "peers", "mine"])
        );
        assert_eq!(who["inputSchema"]["properties"]["peers"]["type"], "boolean");
        assert_eq!(who["inputSchema"]["properties"]["mine"]["type"], "boolean");
        assert_eq!(
            who["inputSchema"]["properties"]["orphans"]["type"],
            "boolean"
        );
        let dismiss = arr.iter().find(|t| t["name"] == "dismiss").unwrap();
        assert_eq!(dismiss["inputSchema"]["additionalProperties"], false);
        assert!(dismiss["inputSchema"].get("required").is_none());
        assert_eq!(
            dismiss["inputSchema"]["properties"]["reservation_id"]["type"],
            "string"
        );
        let card = arr.iter().find(|t| t["name"] == "card").unwrap();
        assert_eq!(card["inputSchema"]["additionalProperties"], false);
        assert_eq!(
            card["inputSchema"]["properties"]["remember"]["type"],
            "boolean"
        );
        assert_eq!(
            card["inputSchema"]["properties"]["forget"]["type"],
            "boolean"
        );
        let list_presets = arr.iter().find(|t| t["name"] == "list_presets").unwrap();
        assert_eq!(list_presets["inputSchema"]["additionalProperties"], false);
        assert_eq!(
            list_presets["inputSchema"]["properties"]["scope"]["enum"],
            json!(["main", "sub", "all"])
        );
        assert_eq!(
            list_presets["inputSchema"]["properties"]["validate"]["type"],
            "boolean"
        );
        let doctor = arr.iter().find(|t| t["name"] == "doctor").unwrap();
        assert_eq!(doctor["inputSchema"]["additionalProperties"], false);
        assert_eq!(
            doctor["inputSchema"]["properties"]["no_start"]["type"],
            "boolean"
        );
        let ask = arr.iter().find(|t| t["name"] == "ask").unwrap();
        assert_eq!(
            ask["inputSchema"]["properties"]["wait_seconds"]["type"],
            "integer"
        );
        assert_eq!(
            ask["inputSchema"]["properties"]["replace"]["type"],
            "boolean"
        );
        assert_eq!(
            ask["inputSchema"]["properties"]["replace_id"]["type"],
            "string"
        );
        assert_eq!(
            ask["inputSchema"]["properties"]["wait_seconds"]["maximum"],
            3600
        );
        let get_result = arr.iter().find(|t| t["name"] == "get_result").unwrap();
        assert_eq!(get_result["inputSchema"]["additionalProperties"], false);
        assert_eq!(
            get_result["inputSchema"]["properties"]["id"]["pattern"],
            "^\\S+$"
        );
        assert_eq!(
            get_result["inputSchema"]["properties"]["operation_id"]["type"],
            "string"
        );
        assert_eq!(
            get_result["inputSchema"]["properties"]["child"]["type"],
            "string"
        );
        assert_eq!(
            get_result["inputSchema"]["properties"]["turn"]["type"],
            "integer"
        );
        assert_eq!(
            get_result["inputSchema"]["properties"]["wait_seconds"]["maximum"],
            3600
        );
        let spawn = arr.iter().find(|t| t["name"] == "spawn").unwrap();
        assert_eq!(
            spawn["inputSchema"]["properties"]["preset"]["type"],
            "string"
        );
        assert_eq!(
            spawn["inputSchema"]["properties"]["prompt"]["type"],
            "string"
        );
        assert_eq!(
            spawn["inputSchema"]["properties"]["subject"]["type"],
            "string"
        );
        assert_eq!(
            spawn["inputSchema"]["properties"]["no_prompt"]["type"],
            "boolean"
        );
        assert_eq!(
            spawn["inputSchema"]["properties"]["wait_seconds"]["maximum"],
            3600
        );
        assert!(
            spawn["inputSchema"].get("required").is_none(),
            "spawn kind is optional when preset is provided"
        );
        let kinds: Vec<&str> = spawn["inputSchema"]["properties"]["kind"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(kinds.contains(&"claude"));
        assert!(kinds.contains(&"claude-code"));
        assert!(kinds.contains(&"dsh"));
        assert!(kinds.contains(&"agy"));
        assert!(kinds.contains(&"antigravity"));
        assert!(kinds.contains(&"antigravity-cli"));

        // Q15: reply requires only ["re", "body"]; "to" is optional and "refuse" is boolean.
        let reply = arr.iter().find(|t| t["name"] == "reply").unwrap();
        assert_eq!(reply["inputSchema"]["required"], json!(["re", "body"]));
        assert_eq!(reply["inputSchema"]["properties"]["re"]["maxLength"], 128);
        assert_eq!(
            reply["inputSchema"]["properties"]["refuse"]["type"],
            "boolean"
        );
        assert_eq!(reply["inputSchema"]["properties"]["to"]["type"], "string");

        let peek = arr.iter().find(|t| t["name"] == "peek").unwrap();
        assert_eq!(peek["inputSchema"]["additionalProperties"], false);
        assert_eq!(peek["inputSchema"]["required"], json!(["child"]));
        assert_eq!(peek["inputSchema"]["properties"]["child"]["type"], "string");
        assert_eq!(
            peek["inputSchema"]["properties"]["lines"]["type"],
            "integer"
        );
        assert_eq!(
            peek["inputSchema"]["properties"]["lines"]["minimum"],
            PEEK_MIN_LINES
        );
        assert_eq!(
            peek["inputSchema"]["properties"]["lines"]["maximum"],
            PEEK_MAX_LINES
        );
        assert_eq!(
            peek["inputSchema"]["properties"]["lines"]["default"],
            PEEK_DEFAULT_LINES
        );

        let answer = arr.iter().find(|t| t["name"] == "answer").unwrap();
        assert_eq!(answer["inputSchema"]["additionalProperties"], false);
        assert_eq!(
            answer["inputSchema"]["required"],
            json!(["child", "prompt_id"])
        );
        assert_eq!(
            answer["inputSchema"]["properties"]["child"]["type"],
            "string"
        );
        assert_eq!(
            answer["inputSchema"]["properties"]["prompt_id"]["pattern"],
            "^prm_[0-9a-f]{32}$"
        );
        assert_eq!(
            answer["inputSchema"]["properties"]["choice"]["type"],
            "string"
        );
        assert_eq!(
            answer["inputSchema"]["properties"]["prompt_text"]["type"],
            "string"
        );
        assert_eq!(
            answer["inputSchema"]["properties"]["prompt_text"]["maxLength"],
            200
        );
        assert!(
            answer["inputSchema"]["properties"].get("keys").is_none(),
            "MCP answer tool MUST NOT expose unrestricted raw keys"
        );
        assert!(
            answer["inputSchema"]["properties"]
                .get("raw_keys")
                .is_none(),
            "MCP answer tool MUST NOT expose raw_keys"
        );
        assert!(
            answer["inputSchema"]["properties"].get("text").is_none(),
            "MCP answer tool MUST NOT expose raw text"
        );
    }

    #[test]
    fn management_tools_are_strictly_phase_1_three_tool_surface() {
        let tools = management_mcp_tools();
        let arr = tools.as_array().unwrap();
        let names: Vec<&str> = arr.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["list_agents", "ask_agent", "get_result"]);
        for t in arr {
            assert_eq!(t["inputSchema"]["type"], "object");
            assert_eq!(t["inputSchema"]["additionalProperties"], false);
        }
        let ask = arr.iter().find(|t| t["name"] == "ask_agent").unwrap();
        assert_eq!(ask["inputSchema"]["required"], json!(["to", "body"]));
        assert_eq!(
            ask["inputSchema"]["properties"]["wait_seconds"]["maximum"],
            3600
        );
    }

    #[test]
    fn management_scope_gating_keeps_legacy_three_tools_and_never_advertises_unimplemented() {
        assert_eq!(MANAGEMENT_TOOL_CATALOG.len(), 13);
        // LegacyBasic ALWAYS stays strictly locked to the original 3 baseline tools,
        // while Full now exposes all 13 implemented Phase 3 management tools (including #38
        // `close_agent`).
        assert_eq!(
            visible_management_tool_names_for_scope(ManagementScope::LegacyBasic),
            vec!["list_agents", "ask_agent", "get_result"]
        );
        assert_eq!(
            visible_management_tool_names_for_scope(ManagementScope::Full),
            vec![
                "list_agents",
                "ask_agent",
                "get_result",
                "peek_agent",
                "send_message",
                "start_agent",
                "interrupt_agent",
                "answer_dialog",
                "rename_agent",
                "close_agent",
                "list_tasks",
                "cancel_task",
                "resolve_delivery"
            ]
        );
        let full_schemas = management_mcp_tools_for_scope(ManagementScope::Full);
        let full_arr = full_schemas.as_array().unwrap();
        let full_names: Vec<&str> = full_arr
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            full_names,
            vec![
                "list_agents",
                "ask_agent",
                "get_result",
                "peek_agent",
                "send_message",
                "start_agent",
                "interrupt_agent",
                "answer_dialog",
                "rename_agent",
                "close_agent",
                "list_tasks",
                "cancel_task",
                "resolve_delivery"
            ]
        );
        let close_tool = full_arr
            .iter()
            .find(|t| t["name"] == "close_agent")
            .unwrap();
        assert_eq!(close_tool["inputSchema"]["required"], json!(["to"]));
        assert_eq!(
            close_tool["inputSchema"]["properties"]["force"]["type"],
            "boolean"
        );
        assert_eq!(
            close_tool["inputSchema"]["properties"]["confirm_snapshot_id"]["pattern"],
            "^cls_[0-9a-f]{32}$"
        );
        let answer_dialog = full_arr
            .iter()
            .find(|t| t["name"] == "answer_dialog")
            .unwrap();
        assert_eq!(
            answer_dialog["inputSchema"]["required"],
            json!(["to", "prompt_id"])
        );
        assert_eq!(
            answer_dialog["inputSchema"]["properties"]["prompt_text"]["type"],
            "string"
        );
        assert!(
            answer_dialog["inputSchema"]["properties"]
                .get("keys")
                .is_none()
        );
        assert!(
            answer_dialog["inputSchema"]["properties"]
                .get("raw_keys")
                .is_none()
        );
        assert!(
            answer_dialog["inputSchema"]["properties"]
                .get("text")
                .is_none()
        );
        for t in full_arr {
            assert_eq!(t["inputSchema"]["type"], "object");
            assert_eq!(t["inputSchema"]["additionalProperties"], false);
        }
        let start = full_arr
            .iter()
            .find(|t| t["name"] == "start_agent")
            .unwrap();
        assert_eq!(start["inputSchema"]["required"], json!(["host"]));
        assert_eq!(
            start["inputSchema"]["properties"]["wait_seconds"]["maximum"],
            3600
        );
        let rename = full_arr
            .iter()
            .find(|t| t["name"] == "rename_agent")
            .unwrap();
        assert_eq!(
            rename["inputSchema"]["required"],
            json!(["to", "full_name"])
        );
        let resolve = full_arr
            .iter()
            .find(|t| t["name"] == "resolve_delivery")
            .unwrap();
        assert_eq!(resolve["inputSchema"]["required"], json!(["action"]));
        assert_eq!(
            resolve["inputSchema"]["properties"]["action"]["enum"],
            json!(["confirm_received", "abandon", "redispatch"])
        );
        assert_eq!(
            resolve["inputSchema"]["properties"]["confirm_not_received"]["type"],
            "boolean"
        );
        assert_eq!(
            resolve["inputSchema"]["properties"]["user_confirmed"]["type"],
            "boolean"
        );
        let cancel = full_arr
            .iter()
            .find(|t| t["name"] == "cancel_task")
            .unwrap();
        assert_eq!(cancel["inputSchema"]["properties"]["id"]["type"], "string");
        assert_eq!(
            cancel["inputSchema"]["properties"]["operation_id"]["type"],
            "string"
        );
        let legacy_schemas = management_mcp_tools_for_scope(ManagementScope::LegacyBasic);
        assert_eq!(legacy_schemas.as_array().unwrap().len(), 3);

        // Once downstream Phase 3 tools are implemented, `LegacyBasic` MUST still expose ONLY
        // the original 3 tools while `Full` unlocks the implemented Phase 3 tools.
        let all_13: Vec<&str> = MANAGEMENT_TOOL_CATALOG.iter().map(|d| d.name).collect();
        assert_eq!(
            visible_management_tool_names_with_implemented(ManagementScope::LegacyBasic, &all_13),
            vec!["list_agents", "ask_agent", "get_result"]
        );
        assert_eq!(
            visible_management_tool_names_with_implemented(ManagementScope::Full, &all_13),
            all_13
        );
    }
}
