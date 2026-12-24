#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

test_bash32_and_set_u_static_lint() {
  local f violations=""
  for f in "$REPO_ROOT/scripts/patmat" "$REPO_ROOT/install.sh" "$REPO_ROOT/tests/run.sh" "$REPO_ROOT/tests/helpers.sh" "$REPO_ROOT"/tests/test_*.sh; do
    [ "$(basename "$f")" = "test_contracts.sh" ] && continue
    local hit
    hit=$(awk '
      /^[[:space:]]*#/ { next }
      /(declare|typeset|local)[[:space:]]+-[a-zA-Z]*[An]/ { print FILENAME ":" NR ": Bash 4+ -A/-n declaration: " $0 }
      /(^|[[:space:];|&])(mapfile|readarray|coproc)([[:space:];]|$)/ { print FILENAME ":" NR ": Bash 4+ builtin: " $0 }
      /\|&|&>>/ { print FILENAME ":" NR ": Bash 4+ redirection: " $0 }
      /\$\{[A-Za-z_][A-Za-z0-9_]*(\^\^?|,,?|~~?)\}/ { print FILENAME ":" NR ": Bash 4+ case expansion: " $0 }
    ' "$f") || { fail "Bash 3.2 portability lint awk failed on $f"; return 1; }
    [ -z "$hit" ] || violations="${violations}${hit}"$'\n'
  done
  [ -z "$violations" ] || fail "Bash 3.2 portability lint failed: $violations"

  # Forbid standalone (( ... )) arithmetic commands in scripts/patmat (octal/expression injection & set -e hazard).
  local arith_cmd_hits
  arith_cmd_hits=$(awk '
    /^[[:space:]]*#/ { next }
    /(^|[[:space:];|&])\(\([^)]*\)\)/ {
      line = $0
      if (line !~ /\$\(\(/) {
        print FILENAME ":" NR ": standalone (( ... )) forbidden under set -e; use [ ... ] after digit check: " $0
      }
    }
  ' "$REPO_ROOT/scripts/patmat") || { fail "standalone (( )) static lint awk failed"; return 1; }
  [ -z "$arith_cmd_hits" ] || fail "Unsafe standalone (( )) lint failed: $arith_cmd_hits"

  # Detect unguarded "${arr[@]}" expansions on arrays initialized empty as arr=() within the same function.
  local set_u_hits
  set_u_hits=$(awk '
    /^[[:space:]]*#/ { next }
    /^[a-zA-Z_][a-zA-Z0-9_]*\(\)[[:space:]]*\{/ { for (k in empty_arr) delete empty_arr[k] }
    {
      line = $0
      while (match(line, /[A-Za-z_][A-Za-z0-9_]*=\(\)/)) {
        decl = substr(line, RSTART, RLENGTH)
        sub(/=\(\)$/, "", decl)
        empty_arr[decl] = 1
        line = substr(line, RSTART + RLENGTH)
      }
      for (a in empty_arr) {
        pat_raw = "\"\\$\\{" a "\\[@\\]\\}\""
        pat_guarded = "\\$\\{" a "\\[@\\]\\+[^}]*\"\\$\\{" a "\\[@\\]\\}\""
        if ($0 ~ pat_raw && $0 !~ pat_guarded) {
          print FILENAME ":" NR ": unguarded empty-array expansion under set -u for " a ": " $0
        }
      }
    }
  ' "$REPO_ROOT/scripts/patmat") || { fail "Bash 3.2 set -u empty-array lint awk failed"; return 1; }
  [ -z "$set_u_hits" ] || fail "Bash 3.2 set -u empty-array lint failed: $set_u_hits"
}

test_cli_usage_and_main_dispatch_sync() {
  local main_cmds usage_cmds
  main_cmds=$(awk '
    /^main\(\)/ { in_main = 1; next }
    in_main && /^}/ { exit }
    in_main && /\)[[:space:]]+[a-z_]+/ {
      line = $0
      sub(/\).*/, "", line)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
      split(line, parts, /\|/)
      cmd = parts[1]
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", cmd)
      if (cmd != "*" && cmd != "help") print cmd
    }
  ' "$REPO_ROOT/scripts/patmat" | sort -u)

  usage_cmds=$("$PATMAT" help | awk '
    /^  patmat [a-z]+/ { print $2 }
  ' | sort -u)

  assert_eq "$main_cmds" "$usage_cmds" "main() subcommands and patmat help usage() must match 1-to-1"

  # CLI patmat help must carry the same 4-part self-contained ask contract as mcp_tools() (goal, context, boundary, return).
  local help_lc
  help_lc=$("$PATMAT" help | tr '[:upper:]' '[:lower:]')
  for kw in goal context boundary return; do
    assert_contains "$help_lc" "$kw" "patmat help must specify self-contained ask field: $kw"
  done
}

test_mcp_schema_and_runtime_contract_sync() {
  local resp tools name_re mcp_names parser_names valid_kinds enum_kinds
  resp=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
    | PATH="$(mock_path)" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 HC_TERMINAL_ID="" "$PATMAT" mcp)
  tools=$(jq -c '.result.tools' <<<"$resp")

  # Every tool must declare type=object, additionalProperties=false, and valid required keys.
  # Phase 3 exposes 16 ordinary tools (Phase 2 15 tools + #40 `cancel_task`).
  jq -e '
    length == 16 and
    any(.[]; .name == "me" and (.inputSchema.properties | length == 0)) and
    any(.[]; .name == "who" and .inputSchema.properties.query.type == "string" and .inputSchema.properties.scope.type == "string" and .inputSchema.properties.peers.type == "boolean" and .inputSchema.properties.mine.type == "boolean" and .inputSchema.properties.orphans.type == "boolean") and
    any(.[]; .name == "dismiss" and .inputSchema.properties.reservation_id.type == "string") and
    any(.[]; .name == "card" and .inputSchema.properties.remember.type == "boolean" and .inputSchema.properties.forget.type == "boolean") and
    any(.[]; .name == "doctor" and .inputSchema.properties.no_start.type == "boolean") and
    any(.[]; .name == "ask" and .inputSchema.properties.wait_seconds.type == "integer" and .inputSchema.properties.replace.type == "boolean" and .inputSchema.properties.replace_id.type == "string") and
    any(.[]; .name == "tell" and .inputSchema.properties.replace.type == "boolean" and .inputSchema.properties.replace_id.type == "string") and
    any(.[]; .name == "cancel_task" and .inputSchema.properties.id.type == "string" and .inputSchema.properties.operation_id.type == "string") and
    any(.[]; .name == "get_result" and .inputSchema.properties.wait_seconds.type == "integer" and .inputSchema.properties.operation_id.type == "string" and .inputSchema.properties.child.type == "string" and .inputSchema.properties.turn.type == "integer") and
    any(.[]; .name == "list_presets" and .inputSchema.properties.scope.type == "string" and .inputSchema.properties.validate.type == "boolean") and
    any(.[]; .name == "peek" and .inputSchema.required == ["child"] and .inputSchema.properties.child.type == "string" and .inputSchema.properties.lines.type == "integer" and .inputSchema.properties.lines.default == 30 and .inputSchema.properties.lines.maximum == 200) and
    any(.[]; .name == "answer" and .inputSchema.required == ["child","prompt_id"] and .inputSchema.properties.child.type == "string" and .inputSchema.properties.prompt_id.type == "string" and .inputSchema.properties.choice.type == "string" and .inputSchema.properties.prompt_text.type == "string" and (.inputSchema.properties | has("keys") | not) and (.inputSchema.properties | has("raw_keys") | not)) and
    any(.[]; .name == "spawn" and .inputSchema.properties.preset.type == "string" and .inputSchema.properties.prompt.type == "string" and .inputSchema.properties.subject.type == "string" and .inputSchema.properties.no_prompt.type == "boolean" and .inputSchema.properties.wait_seconds.type == "integer") and
    any(.[]; .name == "steer" and .inputSchema.properties.child.type == "string" and .inputSchema.properties.body.type == "string" and .inputSchema.properties.turn.type == "integer") and
    any(.[]; .name == "stop" and .inputSchema.properties.child.type == "string" and .inputSchema.properties.turn.type == "integer" and .inputSchema.properties.abandon.type == "boolean" and .inputSchema.properties.timeout_seconds.type == "integer") and
    all(.[];
      .inputSchema.type == "object" and
      .inputSchema.additionalProperties == false and
      ((.inputSchema.required // []) - (.inputSchema.properties | keys) | length == 0)
    )
  ' <<<"$tools" >/dev/null || fail "MCP tool schemas failed structural validation"

  # FULL_NAME_PATTERN in patmat-proto/src/tools.rs must match full_name.pattern on card and spawn, and name.maxLength must be 12.
  name_re=$(awk -F'"' '/^pub const FULL_NAME_PATTERN:/ { print $2; exit }' "$REPO_ROOT/crates/patmat-proto/src/tools.rs")
  assert_eq "$name_re" "$(jq -r '.[] | select(.name=="card") | .inputSchema.properties.full_name.pattern' <<<"$tools")" "card.full_name.pattern must match FULL_NAME_PATTERN"
  assert_eq "$name_re" "$(jq -r '.[] | select(.name=="spawn") | .inputSchema.properties.full_name.pattern' <<<"$tools")" "spawn.full_name.pattern must match FULL_NAME_PATTERN"
  assert_eq "12" "$(jq -r '.[] | select(.name=="card") | .inputSchema.properties.name.maxLength' <<<"$tools")" "card.name.maxLength must be 12"
  assert_eq "12" "$(jq -r '.[] | select(.name=="spawn") | .inputSchema.properties.name.maxLength' <<<"$tools")" "spawn.name.maxLength must be 12"
  assert_eq '^\S+$' "$(jq -r '.[] | select(.name=="reply") | .inputSchema.properties.re.pattern' <<<"$tools")" "reply.re.pattern must forbid whitespace"
  assert_eq '["re","body"]' "$(jq -c '.[] | select(.name=="reply") | .inputSchema.required' <<<"$tools")" "reply MCP schema must require only re and body (Q15)"
  assert_eq "boolean" "$(jq -r '.[] | select(.name=="reply") | .inputSchema.properties.refuse.type' <<<"$tools")" "reply MCP schema must declare boolean refuse (Q15)"

  # Tool names in patmat-proto ordinary_mcp_tools() must match Rust mcp.rs ORDINARY_TOOL_NAMES 1-to-1,
  # and scripts/patmat must contain ZERO Bash JSON-RPC MCP loop (board #25 Q2 takeover).
  mcp_names=$(jq -r '.[].name' <<<"$tools" | sort -u)
  parser_names=$(awk '
    /^pub const ORDINARY_TOOL_NAMES:/ { on = 1; next }
    on && /^\];/ { exit }
    on {
      line = $0
      while (match(line, /"[a-z_]+"/)) {
        print substr(line, RSTART + 1, RLENGTH - 2)
        line = substr(line, RSTART + RLENGTH)
      }
    }
  ' "$REPO_ROOT/crates/patmat/src/mcp.rs" | sort -u)
  assert_eq "$mcp_names" "$parser_names" "ordinary_mcp_tools() names must match Rust mcp.rs ORDINARY_TOOL_NAMES"
  local bash_mcp_leaks
  bash_mcp_leaks=$(awk '/^[[:space:]]*#/ { next } /MCP_CALL|mcp_send|mcp_tools\(/ { print FILENAME ":" NR ": " $0 }' "$REPO_ROOT/scripts/patmat")
  [ -z "$bash_mcp_leaks" ] || fail "transitional Bash MCP loop still present in scripts/patmat: $bash_mcp_leaks"

  # Outside host, ordinary `patmat mcp` must fail closed with 0 tools.
  local outside_resp
  outside_resp=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
    | PATH="$(mock_path)" HERDR_ENV="" HERDR_PANE_ID="" HC_TERMINAL_ID="" "$PATMAT" mcp)
  assert_eq "0" "$(jq -r '.result.tools | length' <<<"$outside_resp")" "ordinary patmat mcp outside host must expose 0 tools"

  # Management MCP tool names in patmat-proto management_mcp_tools() must match Rust mcp.rs MANAGEMENT_TOOL_NAMES (3 tools).
  local mgmt_proto_names mgmt_parser_names
  mgmt_proto_names=$(awk '
    /^pub fn management_mcp_tools\(/ { on = 1; next }
    on && /^\}/ { exit }
    on && /"name":[[:space:]]*"[a-z_]+"/ {
      line = $0
      sub(/.*"name":[[:space:]]*"/, "", line)
      sub(/".*/, "", line)
      if (line != "") print line
    }
  ' "$REPO_ROOT/crates/patmat-proto/src/tools.rs" | sort -u)
  mgmt_parser_names=$(awk '
    /^pub const MANAGEMENT_TOOL_NAMES:/ {
      line = $0
      while (match(line, /"[a-z_]+"/)) {
        print substr(line, RSTART + 1, RLENGTH - 2)
        line = substr(line, RSTART + RLENGTH)
      }
      if ($0 ~ /\];/) exit
      on = 1; next
    }
    on && /^\];/ { exit }
    on {
      line = $0
      while (match(line, /"[a-z_]+"/)) {
        print substr(line, RSTART + 1, RLENGTH - 2)
        line = substr(line, RSTART + RLENGTH)
      }
    }
  ' "$REPO_ROOT/crates/patmat/src/mcp.rs" | sort -u)
  assert_eq "$mgmt_proto_names" "$mgmt_parser_names" "management_mcp_tools() names must match Rust mcp.rs MANAGEMENT_TOOL_NAMES"
  assert_eq "3" "$(printf '%s\n' "$mgmt_parser_names" | wc -l | tr -d ' ')" "MANAGEMENT_TOOL_NAMES must expose strictly 3 tools"

  # spawn.kind.enum must match the shared Rust allowlist (patmat-core/src/spawn.rs) and exclude dsh (Q25).
  valid_kinds=$(awk '
    /^pub const SPAWNABLE_KINDS:/ { in_kinds = 1; next }
    in_kinds && /^\];/ { in_kinds = 0; next }
    in_kinds && /"[a-z0-9-]+"/ {
      line = $0
      gsub(/^[^"]*"|".*$/, "", line)
      if (line != "") print line
    }
    /^pub const SPAWN_KIND_ALIASES:/ { in_alias = 1; next }
    in_alias && /^\];/ { in_alias = 0; next }
    in_alias && /\("[a-z0-9-]+",/ {
      line = $0
      gsub(/^[^"]*"|".*$/, "", line)
      if (line != "") print line
    }
  ' "$REPO_ROOT/crates/patmat-core/src/spawn.rs" | sort -u)
  enum_kinds=$(jq -r '.[] | select(.name=="spawn") | .inputSchema.properties.kind.enum[]' <<<"$tools" | sort -u)
  assert_eq "$valid_kinds" "$enum_kinds" "spawn.kind.enum must match Rust SPAWNABLE_KINDS + SPAWN_KIND_ALIASES"
  assert_contains "$enum_kinds" "dsh" "dsh must be present in spawn.kind.enum after Issue #45 formal ACP launch"
}

test_cross_file_hc_and_mod_js_parity() {
  local rust_ttl js_ttl_expr js_ttl rust_shells js_shells
  rust_ttl=$(awk '/^pub const DOING_TTL_MS:/ { gsub(/[^0-9]/, "", $NF); print $NF; exit }' "$REPO_ROOT/crates/patmat-core/src/lib.rs")
  js_ttl_expr=$(awk -F'=' '/^const DOING_TTL_MS =/ { sub(/;.*/, "", $2); print $2; exit }' "$REPO_ROOT/mods/patmat/main.js")
  js_ttl=$(( js_ttl_expr ))
  assert_eq "$rust_ttl" "$js_ttl" "DOING_TTL_MS must match between patmat-core and mods/patmat/main.js"

  rust_shells=$(awk '
    /^pub const SHELL_NAMES:/ { on = 1; next }
    on && /^\];/ { exit }
    on {
      line = $0
      while (match(line, /"[a-z]+"/)) {
        print substr(line, RSTART + 1, RLENGTH - 2)
        line = substr(line, RSTART + RLENGTH)
      }
    }
  ' "$REPO_ROOT/crates/patmat-core/src/identity.rs" | sort -u | tr '\n' '|')
  js_shells=$(awk -F'/' '/^const SHELL_RE =/ { print $2; exit }' "$REPO_ROOT/mods/patmat/main.js" \
    | sed -E 's/^\^\(//; s/\)\$$//' | tr '|' '\n' | sort -u | tr '\n' '|')
  assert_eq "$rust_shells" "$js_shells" "shell detection list must match between patmat-core SHELL_NAMES and mods/patmat/main.js"
}

test_pointer_skill_and_markdown_links() {
  local ptr ptr_bytes
  ptr=$("$PATMAT" pointer)
  assert_contains "$ptr" "## pat&mat" "pointer must include ## pat&mat heading"
  assert_contains "$ptr" "patmat card" "pointer must include literal patmat card"
  ptr_bytes=$(printf '%s\n' "$ptr" | wc -c | tr -d ' ')
  [ "$ptr_bytes" -le 500 ] || fail "pointer_text exceeds 500-byte context budget ($ptr_bytes bytes)"

  # SKILL.md frontmatter contract
  [ -f "$REPO_ROOT/SKILL.md" ] || fail "SKILL.md missing"
  local fm_ok
  fm_ok=$(awk '
    NR == 1 && $0 == "---" { in_fm = 1; next }
    in_fm && $0 == "---" { closed = 1; exit }
    in_fm && /^name:[[:space:]]*pat-mat[[:space:]]*$/ { has_name = 1 }
    in_fm && /^description:[[:space:]]*[^[:space:]].*/ { has_desc = 1 }
    END { if (in_fm && closed && has_name && has_desc) print "ok" }
  ' "$REPO_ROOT/SKILL.md")
  assert_eq "ok" "$fm_ok" "SKILL.md must have valid frontmatter with name: pat-mat and non-empty description"

  # Strict post-ablation context budget gates: SETUP.md deleted, AGENTS.md <= 200B, SKILL.md <= 320B, pointer <= 500B.
  [ ! -e "$REPO_ROOT/SETUP.md" ] || fail "SETUP.md failed ablation prune rule and must remain deleted"
  [ -f "$REPO_ROOT/AGENTS.md" ] || fail "AGENTS.md missing"
  local agents_bytes skill_bytes
  agents_bytes=$(wc -c <"$REPO_ROOT/AGENTS.md" | tr -d ' ')
  skill_bytes=$(wc -c <"$REPO_ROOT/SKILL.md" | tr -d ' ')
  [ "$agents_bytes" -le 200 ] || fail "AGENTS.md exceeds 200-byte minimal root budget ($agents_bytes bytes)"
  [ "$skill_bytes" -le 320 ] || fail "SKILL.md exceeds 320-byte pointer budget ($skill_bytes bytes)"

  # Every relative local Markdown link in repo *.md files must resolve to an existing path.
  local md missing=""
  for md in "$REPO_ROOT"/*.md; do
    [ -f "$md" ] || continue
    local targets t
    targets=$(awk '
      {
        line = $0
        while (match(line, /\]\([^)]+\)/)) {
          raw = substr(line, RSTART + 2, RLENGTH - 3)
          line = substr(line, RSTART + RLENGTH)
          if (raw ~ /^(https?:|mailto:|#)/) continue
          sub(/#.*/, "", raw)
          if (raw != "") print raw
        }
      }
    ' "$md")
    for t in $targets; do
      [ -e "$REPO_ROOT/$t" ] || missing="${missing}$(basename "$md")->$t "
    done
  done
  [ -z "$missing" ] || fail "Broken relative Markdown links: $missing"
}

scan_direct_host_calls() {
  awk '
    BEGIN {
      sq = "'\''"
      dq = "\""
      bs = "\\"
      err_cmd = "cat >&2"
      legacy_fn_names = "herdr_call|hc_call|hc_get_agent|host_roster|host_agent|host_deliver|host_self|find_codex_pane"
      legacy_sym_re = "(^|[^A-Za-z0-9_])(" legacy_fn_names "|HC_AGENT)([^A-Za-z0-9_]|$)"
      legacy_fn_re = "^(" legacy_fn_names ")$"
      legacy_newid_re = "(^|[^A-Za-z0-9_])new_id$"
      # Command-position states shared by find_closing_cmd_paren and scan_line/scan_command:
      #   CMD_ARGS       (0): inside simple-command arguments
      #   CMD_EXEC       (1): target command after wrapper (command/builtin/exec/env/external time)
      #   CMD_SIMPLE     (2): simple-command prefix after leading redirect or VAR=val assignment
      #   CMD_KW         (3): full pipeline-start reserved-word position (accepts `time` and `!`)
      #   CMD_TIME_OPT   (4): immediately after reserved-word `time` (accepts single bare `-p` or `!`)
      #   CMD_AFTER_TIME (5): immediately after `time -p` (accepts `!`, forbids `time` and `-p`)
      #   CMD_PIPE_CMD   (6): immediately after `|`/`|&`, `!`, or function header (forbids `time`, `-p`, and `!`)
      CMD_ARGS = 0
      CMD_EXEC = 1
      CMD_SIMPLE = 2
      CMD_KW = 3
      CMD_TIME_OPT = 4
      CMD_AFTER_TIME = 5
      CMD_PIPE_CMD = 6
      # Shared sub-state constants for case/for-select/boundary tracking:
      CASE_NONE = 0
      CASE_WORD = 1
      CASE_IN = 2
      CASE_PAT = 3
      FOR_NONE = 0
      FOR_VAR = 1
      FOR_IN_OR_DO = 2
      BOUNDARY_NONE = 0
      BOUNDARY_AFTER_COMPOUND = -1
      DQ_MODE_ADAPTIVE = -1
      MEMO_S = ""
    }
    function check_unclosed() {
      if (in_sq_heredoc) {
        printf "scan_direct_host_calls: unclosed single-quoted heredoc (%s) in %s\n", heredoc_delim, prev_file | err_cmd
        unclosed_err = 1
        in_sq_heredoc = 0
        heredoc_delim = ""
        heredoc_strip_tabs = 0
      }
    }
    function is_ws(ch) { return (ch == " " || ch == "\t" || ch == "\r") }
    function skip_ws(s, pos, n) {
      while (pos <= n && is_ws(substr(s, pos, 1))) pos++
      return pos
    }
    function is_meta(ch) {
      return (ch == ";" || ch == "&" || ch == "|" || ch == "(" || ch == ")" || ch == "<" || ch == ">")
    }
    function is_procsub_at(s, pos, n,    ch) {
      ch = substr(s, pos, 1)
      return ((ch == "<" || ch == ">") && pos + 1 <= n && substr(s, pos + 1, 1) == "(")
    }
    function is_valid_assign_lhs(lhs) {
      return (lhs ~ /^[A-Za-z_][A-Za-z0-9_]*(\[[^]]+\])?(\+)?$/)
    }
    function is_assign_raw(word,    eq_pos, pre) {
      eq_pos = index(word, "=")
      if (eq_pos <= 1) return 0
      pre = substr(word, 1, eq_pos - 1)
      return is_valid_assign_lhs(pre)
    }
    function fn_parens_end(s, pos, n,    p) {
      p = skip_ws(s, pos, n)
      if (p + 1 <= n && substr(s, p, 2) == "()") return p + 2
      return 0
    }
    function cmd_sep_len(s, pos, n,    ch, nxt) {
      ch = substr(s, pos, 1)
      if (ch == ";") {
        nxt = (pos + 1 <= n ? substr(s, pos + 1, 1) : "")
        if (nxt == ";") return (pos + 2 <= n && substr(s, pos + 2, 1) == "&" ? 3 : 2)
        if (nxt == "&") return 2
        return 1
      }
      if (ch == "&") return (pos + 1 <= n && substr(s, pos + 1, 1) == "&" ? 2 : 1)
      if (ch == "|") return (pos + 1 <= n && (substr(s, pos + 1, 1) == "|" || substr(s, pos + 1, 1) == "&") ? 2 : 1)
      return 0
    }
    function cmd_sep_next_pos(s, pos, slen) {
      if (substr(s, pos, 1) == "|" && (slen == 1 || substr(s, pos, 2) == "|&")) return CMD_PIPE_CMD
      return CMD_KW
    }
    function classify_reserved_word(cmd_pos, w_raw, w_q) {
      # Single source of truth for shell reserved words and Bash 3.2 `time`/`!` prefix rules,
      # shared by find_closing_cmd_paren and scan_command.
      # Bash 3.2 (SPEC-02/SPEC-05): reserved-word `time` is recognized only bare/unquoted
      # in CMD_KW (never re-entered after `time`, `!`, `|`, redirect, or assignment) and
      # accepts at most one immediately following bare unquoted `-p`. Linux Bash 5
      # `time -p --` is an intentional cross-version boundary (SPEC-05).
      # Pipeline negation `!` is accepted in CMD_KW/CMD_TIME_OPT/CMD_AFTER_TIME, never after `|` or `!`.
      if (w_q || cmd_pos < CMD_KW) return ""
      if (cmd_pos == CMD_TIME_OPT && w_raw == "-p") return "after_time"
      if (cmd_pos == CMD_KW && w_raw == "time") return "time_opt"
      if (cmd_pos != CMD_PIPE_CMD && w_raw == "!") return "pipe_cmd"
      if (w_raw == "case") return "case"
      if (w_raw == "for" || w_raw == "select") return "for"
      if (w_raw == "function") return "function"
      if (w_raw == "if" || w_raw == "while" || w_raw == "until" || w_raw == "{") return "kw"
      if (cmd_pos == CMD_KW && (w_raw == "then" || w_raw == "elif" || w_raw == "else" || w_raw == "do")) return "kw"
      if (cmd_pos == CMD_KW && (w_raw == "esac" || w_raw == "}" || w_raw == "fi" || w_raw == "done")) {
        return (w_raw == "esac" ? "esac" : "compound_end")
      }
      return ""
    }
    function classify_after_compound(w_raw, w_q, case_d) {
      if (w_q) return ""
      if (w_raw == "then" || w_raw == "else" || w_raw == "elif" || w_raw == "do" || w_raw == "{") return "kw"
      if (w_raw == "esac" && case_d > 0) return "esac"
      if (w_raw == "fi" || w_raw == "done" || w_raw == "}") return "compound_end"
      return ""
    }
    function basename_of(path,    tmp) {
      tmp = path
      sub(/^.*\//, "", tmp)
      return tmp
    }
    function skip_sq(s, pos, n,    i) {
      for (i = pos; i <= n; i++) if (substr(s, i, 1) == sq) return i + 1
      return n + 1
    }
    function skip_ansic_sq(s, pos, n,    i, ch) {
      i = pos
      while (i <= n) {
        ch = substr(s, i, 1)
        if (ch == bs) { i += (i + 1 <= n ? 2 : 1); continue }
        if (ch == sq) return i + 1
        i++
      }
      return n + 1
    }
    function scan_backtick(s, pos, n, in_dq,    i, ch, nxt, inner) {
      i = pos
      inner = ""
      while (i <= n) {
        ch = substr(s, i, 1)
        if (ch == bs && i + 1 <= n) {
          nxt = substr(s, i + 1, 1)
          inner = inner ((nxt == "$" || nxt == "`" || nxt == bs || (in_dq && nxt == dq)) ? nxt : ch nxt)
          i += 2
          continue
        }
        if (ch == "`") { BT_NEXT = i + 1; BT_INNER = inner; return 1 }
        inner = inner ch
        i++
      }
      BT_NEXT = n + 1
      BT_INNER = inner
      return 0
    }
    function memo_reset(s,    k) {
      if (s != MEMO_S) {
        for (k in MEMO) delete MEMO[k]
        MEMO_S = s
      }
    }
    function skip_dollar_paren(s, pos, n, dq_mode,    a_end, p_end, key, res) {
      memo_reset(s)
      key = "dp" SUBSEP pos SUBSEP dq_mode
      if (key in MEMO) return MEMO[key]
      if (pos + 2 <= n && substr(s, pos, 3) == "$((") {
        if (dq_mode == DQ_MODE_ADAPTIVE) a_end = find_closing_arith_paren(s, pos + 3, n)
        else a_end = find_closing_arith_paren_raw(s, pos + 3, n, dq_mode)
        if (a_end < n && substr(s, a_end + 1, 1) == ")") {
          res = a_end + 2
          MEMO[key] = res
          return res
        }
      }
      p_end = find_closing_cmd_paren(s, pos + 2, n, dq_mode)
      res = (p_end <= n ? p_end + 1 : n + 1)
      MEMO[key] = res
      return res
    }
    function skip_subst_or_quote(s, pos, n, in_dq, dq_mode,    ch, nxt, b_end) {
      ch = substr(s, pos, 1)
      if (!in_dq && ch == sq) return skip_sq(s, pos + 1, n)
      if (ch == dq) return skip_dq_pos(s, pos + 1, n, dq_mode)
      if (ch == bs) return (pos + 1 <= n ? pos + 2 : n + 1)
      if (ch == "`") { scan_backtick(s, pos + 1, n, in_dq); return BT_NEXT }
      if (ch == "$" && pos + 1 <= n) {
        nxt = substr(s, pos + 1, 1)
        if (!in_dq && nxt == sq) return skip_ansic_sq(s, pos + 2, n)
        if (nxt == "(") return skip_dollar_paren(s, pos, n, dq_mode)
        if (nxt == "{") {
          if (dq_mode == DQ_MODE_ADAPTIVE) b_end = find_closing_brace(s, pos + 2, n)
          else b_end = find_closing_brace_raw(s, pos + 2, n, dq_mode)
          return (b_end <= n ? b_end + 1 : n + 1)
        }
      }
      return 0
    }
    function skip_dq_pos(s, pos, n, dq_mode,    i, ch, nxt) {
      i = pos
      while (i <= n) {
        ch = substr(s, i, 1)
        if (ch == dq) return i + 1
        nxt = skip_subst_or_quote(s, i, n, 1, dq_mode)
        if (nxt > 0) { i = nxt; continue }
        i++
      }
      return n + 1
    }
    function find_closing_brace_raw(s, pos, n, delim_in_dq,    i, ch, nxt, depth, key) {
      memo_reset(s)
      key = "br" SUBSEP pos SUBSEP delim_in_dq
      if (key in MEMO) return MEMO[key]
      depth = 1
      i = pos
      while (i <= n) {
        nxt = skip_subst_or_quote(s, i, n, delim_in_dq, delim_in_dq)
        if (nxt > 0) { i = nxt; continue }
        ch = substr(s, i, 1)
        if (ch == "{") { depth++; i++; continue }
        if (ch == "}") { depth--; if (depth == 0) { MEMO[key] = i; return i }; i++; continue }
        i++
      }
      MEMO[key] = n + 1
      return n + 1
    }
    function find_closing_brace(s, pos, n,    b0) {
      # Bash 3.2 pairs single quotes around `"`/`}` even inside "${...}" (delim_in_dq=0).
      # Only if that fails to close (e.g. Bash 5 unpaired literal single quote, or nested $((...))),
      # fall back to delim_in_dq=1. Combined with MEMO and dq_mode propagation, this avoids exponential re-scans.
      b0 = find_closing_brace_raw(s, pos, n, 0)
      if (b0 <= n) return b0
      return find_closing_brace_raw(s, pos, n, 1)
    }
    function find_closing_arith_paren_raw(s, pos, n, delim_in_dq,    i, ch, nxt, depth, key) {
      memo_reset(s)
      key = "ap" SUBSEP pos SUBSEP delim_in_dq
      if (key in MEMO) return MEMO[key]
      depth = 1
      i = pos
      while (i <= n) {
        nxt = skip_subst_or_quote(s, i, n, delim_in_dq, delim_in_dq)
        if (nxt > 0) { i = nxt; continue }
        ch = substr(s, i, 1)
        if (ch == "(") { depth++; i++; continue }
        if (ch == ")") {
          depth--
          if (depth == 0) { MEMO[key] = i; return i }
          i++; continue
        }
        i++
      }
      MEMO[key] = n + 1
      return n + 1
    }
    function find_closing_arith_paren(s, pos, n,    a0) {
      # Delimiter matching tries Bash 3.2 single-quote pairing first (delim_in_dq=0) and falls back
      # to Bash 5 literal single-quote mode (delim_in_dq=1) whenever pass 1 cannot close.
      # scan_dollar always scans the extracted arithmetic body with in_dq=1 per POSIX §2.6.4 (SPEC-01).
      a0 = find_closing_arith_paren_raw(s, pos, n, 0)
      if (a0 < n && substr(s, a0 + 1, 1) == ")") return a0
      return find_closing_arith_paren_raw(s, pos, n, 1)
    }
    function find_closing_cmd_paren(s, pos, n, dq_mode,    i, ch, depth, case_d, case_st, pat_open, pat_start, pat_need_word, cmd_pos, after_compound, for_st, boundary, wend, word, kw, slen, rlen, nxt, fn_end, a_end) {
      depth = 1; i = pos
      case_d = 0; case_st = CASE_NONE; pat_open = 0; pat_start = 0; pat_need_word = 0
      cmd_pos = CMD_KW; after_compound = 0; for_st = FOR_NONE
      while (i <= n) {
        i = skip_ws(s, i, n)
        if (i > n) break
        ch = substr(s, i, 1)
        if (ch == "#") return n + 1

        boundary = BOUNDARY_NONE
        if (case_st == CASE_NONE) {
          rlen = redirect_op_len(s, i, n)
          if (rlen > 0) {
            if (cmd_pos >= CMD_KW) cmd_pos = CMD_SIMPLE
            i = skip_ws(s, i + rlen, n)
            if (i <= n && substr(s, i, 1) != "#" && (!is_meta(substr(s, i, 1)) || is_procsub_at(s, i, n))) {
              wend = skip_word_pos(s, i, n, dq_mode)
              if (wend > i) i = wend
            }
            continue
          }
        }

        if (ch == "(") {
          if (case_st == CASE_PAT && !pat_open && pat_start) {
            pat_open = 1; pat_start = 0; pat_need_word = 1; i++; continue
          }
          if (case_st == CASE_NONE && (cmd_pos >= CMD_KW || for_st == FOR_VAR) && i + 1 <= n && substr(s, i + 1, 1) == "(") {
            a_end = find_closing_arith_paren_raw(s, i + 2, n, 0)
            if (a_end < n && substr(s, a_end + 1, 1) == ")") {
              i = a_end + 2; boundary = BOUNDARY_AFTER_COMPOUND
            } else {
              depth++; boundary = CMD_KW; i++
            }
          } else {
            depth++; boundary = CMD_KW; i++
          }
        } else if (ch == ")") {
          if (case_st == CASE_PAT && !pat_need_word) {
            case_st = CASE_NONE; pat_open = 0; pat_start = 0; pat_need_word = 0
            boundary = CMD_KW; i++
          } else {
            depth--
            if (depth == 0) return i
            boundary = BOUNDARY_AFTER_COMPOUND; i++
          }
        } else if (case_st == CASE_PAT && ch == "|") {
          pat_start = 0; pat_need_word = 1; i++; continue
        } else {
          slen = cmd_sep_len(s, i, n)
          if (slen > 0) {
            if (ch == ";" && slen >= 2 && case_d > 0) {
              case_st = CASE_PAT; pat_open = 0; pat_start = 1; pat_need_word = 1
            } else if (case_st == CASE_PAT) {
              case_st = CASE_NONE; pat_open = 0; pat_start = 0; pat_need_word = 0
            }
            boundary = cmd_sep_next_pos(s, i, slen)
            i += slen
          }
        }

        if (boundary != BOUNDARY_NONE) {
          # Single-point command-boundary state reset (STD-OPT-03).
          cmd_pos = (boundary > 0 ? boundary : CMD_ARGS)
          after_compound = (boundary == BOUNDARY_AFTER_COMPOUND ? 1 : 0)
          for_st = FOR_NONE
          continue
        }

        if (is_meta(ch) && !is_procsub_at(s, i, n)) {
          if (case_st == CASE_PAT) pat_start = 0
          if (cmd_pos == CMD_TIME_OPT) cmd_pos = CMD_AFTER_TIME
          i++; continue
        }

        wend = skip_word_pos(s, i, n, dq_mode)
        if (wend <= i) { i++; continue }
        word = substr(s, i, wend - i)

        if (case_st == CASE_WORD) {
          case_st = CASE_IN; after_compound = 0; i = wend; continue
        }
        if (case_st == CASE_IN) {
          if (word == "in") { case_st = CASE_PAT; pat_open = 0; pat_start = 1; pat_need_word = 1 }
          after_compound = 0; i = wend; continue
        }
        if (case_st == CASE_PAT) {
          if (pat_start && !pat_open && word == "esac") {
            if (case_d > 0) case_d--
            case_st = CASE_NONE; pat_open = 0; pat_start = 0; pat_need_word = 0; cmd_pos = CMD_ARGS; after_compound = 1
          } else {
            pat_start = 0; pat_need_word = 0
          }
          i = wend; continue
        }

        if (after_compound) {
          kw = classify_after_compound(word, 0, case_d)
          after_compound = 0
          if (kw == "kw") { cmd_pos = CMD_KW; i = wend; continue }
          if (kw == "esac") { case_d--; after_compound = 1; i = wend; continue }
          if (kw == "compound_end") { after_compound = 1; i = wend; continue }
        }
        if (for_st == FOR_VAR) {
          for_st = FOR_IN_OR_DO; cmd_pos = CMD_ARGS; i = wend; continue
        }
        if (for_st == FOR_IN_OR_DO) {
          for_st = FOR_NONE
          cmd_pos = (word == "do" ? CMD_KW : CMD_ARGS)
          i = wend; continue
        }
        if (cmd_pos != CMD_ARGS) {
          kw = classify_reserved_word(cmd_pos, word, 0)
          if (kw == "case") {
            case_d++; case_st = CASE_WORD; pat_open = 0; pat_start = 0; pat_need_word = 0; cmd_pos = CMD_ARGS
          } else if (kw == "esac") {
            if (case_d > 0) case_d--
            case_st = CASE_NONE; pat_open = 0; pat_start = 0; pat_need_word = 0; cmd_pos = CMD_ARGS; after_compound = 1
          } else if (kw == "for") {
            for_st = FOR_VAR; cmd_pos = CMD_ARGS
          } else if (kw == "time_opt") {
            cmd_pos = CMD_TIME_OPT
          } else if (kw == "after_time") {
            cmd_pos = CMD_AFTER_TIME
          } else if (kw == "pipe_cmd") {
            cmd_pos = CMD_PIPE_CMD
          } else if (kw == "kw") {
            cmd_pos = CMD_KW
          } else if (kw == "compound_end") {
            cmd_pos = CMD_ARGS; after_compound = 1
          } else if (kw == "function") {
            fn_end = 0
            nxt = skip_ws(s, wend, n)
            if (nxt <= n && !is_meta(substr(s, nxt, 1)) && substr(s, nxt, 1) != "#") {
              wend = skip_word_pos(s, nxt, n, dq_mode)
              fn_end = fn_parens_end(s, wend, n)
              if (fn_end > 0) wend = fn_end
            }
            nxt = skip_ws(s, wend, n)
            cmd_pos = ((fn_end > 0 || (nxt <= n && substr(s, nxt, 1) == "{")) ? CMD_PIPE_CMD : CMD_ARGS)
          } else if (cmd_pos >= CMD_SIMPLE && is_assign_raw(word)) {
            cmd_pos = CMD_SIMPLE
          } else if (cmd_pos >= CMD_KW && index(word, sq) == 0 && index(word, dq) == 0 && index(word, bs) == 0) {
            fn_end = fn_parens_end(s, wend, n)
            if (fn_end > 0) { wend = fn_end; cmd_pos = CMD_PIPE_CMD }
            else cmd_pos = CMD_ARGS
          } else {
            cmd_pos = CMD_ARGS
          }
        }
        i = wend
      }
      return n + 1
    }
    function scan_param_expansion(inner, in_dq, check_legacy,    rest, prefix_ch, var_len, sub_end, sub_expr, nxt_ch, depth, i, n, ch) {
      if (inner ~ /^[#!]?HC_AGENT([^A-Za-z0-9_]|$)/) return 1
      # Partition inner into non-overlapping spans (name, optional [subscript], operator/tail)
      # so each span is scanned at most once (eliminating overlapping O(2^k) re-scans).
      prefix_ch = substr(inner, 1, 1)
      rest = inner
      if (prefix_ch == "#" || prefix_ch == "!") rest = substr(rest, 2)
      var_len = 0
      if (match(rest, /^[A-Za-z_][A-Za-z0-9_]*/)) var_len = RLENGTH
      else if (match(rest, /^[0-9]+/)) var_len = RLENGTH
      else if (length(rest) >= 1 && index("@*#?-$!", substr(rest, 1, 1)) > 0) var_len = 1
      if (var_len == 0) return scan_embedded_subst(inner, in_dq, check_legacy)
      rest = substr(rest, var_len + 1)
      if (substr(rest, 1, 1) == "[") {
        n = length(rest); depth = 1; sub_end = 0
        for (i = 2; i <= n; i++) {
          ch = substr(rest, i, 1)
          if (ch == "[") depth++
          else if (ch == "]") { depth--; if (depth == 0) { sub_end = i; break } }
        }
        if (sub_end <= 1) return scan_embedded_subst(rest, in_dq, check_legacy)
        sub_expr = substr(rest, 2, sub_end - 2)
        if (sub_expr != "" && scan_embedded_subst(sub_expr, in_dq, 1)) return 1
        rest = substr(rest, sub_end + 1)
      }
      if (rest == "") return 0
      if (prefix_ch != "#" && prefix_ch != "!" && substr(rest, 1, 1) == ":" && length(rest) >= 2) {
        nxt_ch = substr(rest, 2, 1)
        if (nxt_ch != "-" && nxt_ch != "=" && nxt_ch != "?" && nxt_ch != "+") {
          # Substring offset/length is evaluated in arithmetic context (single quotes do not suppress $(...)).
          return scan_embedded_subst(substr(rest, 2), 1, 1)
        }
      }
      return scan_embedded_subst(rest, in_dq, check_legacy)
    }
    function scan_dollar(s, pos, n, in_dq, check_legacy,    a_end, p_end, b_end, inner, var_rest) {
      if (pos + 2 <= n && substr(s, pos, 3) == "$((") {
        a_end = find_closing_arith_paren(s, pos + 3, n)
        if (a_end < n && substr(s, a_end + 1, 1) == ")") {
          inner = substr(s, pos + 3, a_end - pos - 3)
          if (inner != "" && scan_embedded_subst(inner, 1, 1)) { SD_NEXT = n + 1; return 1 }
          SD_NEXT = a_end + 2
          return 0
        }
      }
      if (pos + 1 <= n && substr(s, pos + 1, 1) == "(") {
        p_end = find_closing_cmd_paren(s, pos + 2, n, DQ_MODE_ADAPTIVE)
        inner = (p_end <= n ? substr(s, pos + 2, p_end - pos - 2) : substr(s, pos + 2))
        if (scan_line(inner)) { SD_NEXT = n + 1; return 1 }
        SD_NEXT = (p_end <= n ? p_end + 1 : n + 1)
        return 0
      }
      if (pos + 1 <= n && substr(s, pos + 1, 1) == "{") {
        b_end = find_closing_brace(s, pos + 2, n)
        inner = (b_end <= n ? substr(s, pos + 2, b_end - pos - 2) : substr(s, pos + 2))
        if (scan_param_expansion(inner, in_dq, check_legacy)) { SD_NEXT = n + 1; return 1 }
        SD_NEXT = (b_end <= n ? b_end + 1 : n + 1)
        return 0
      }
      var_rest = substr(s, pos + 1)
      if (var_rest ~ /^HC_AGENT([^A-Za-z0-9_]|$)/) { SD_NEXT = n + 1; return 1 }
      SD_NEXT = pos + 1
      return 0
    }
    function read_dq_segment(s, pos, n,    i, ch, nxt, val, sd_next, bt_next, bt_inner) {
      i = pos
      val = ""
      while (i <= n) {
        ch = substr(s, i, 1)
        if (ch == dq) { DQ_NEXT = i + 1; DQ_VAL = val; return 0 }
        if (ch == bs) {
          if (i + 1 <= n) {
            nxt = substr(s, i + 1, 1)
            val = val ((nxt == "$" || nxt == "`" || nxt == dq || nxt == bs) ? nxt : ch nxt)
            i += 2
          } else {
            val = val ch; i++
          }
          continue
        }
        if (ch == "$") {
          if (scan_dollar(s, i, n, 1, 0)) { DQ_NEXT = n + 1; DQ_VAL = ""; return 1 }
          sd_next = SD_NEXT
          val = val substr(s, i, sd_next - i)
          i = sd_next
          continue
        }
        if (ch == "`") {
          scan_backtick(s, i + 1, n, 1)
          bt_next = BT_NEXT; bt_inner = BT_INNER
          if (scan_line(bt_inner)) { DQ_NEXT = n + 1; DQ_VAL = ""; return 1 }
          val = val substr(s, i, bt_next - i)
          i = bt_next
          continue
        }
        val = val ch
        i++
      }
      DQ_NEXT = n + 1; DQ_VAL = val
      return 0
    }
    function scan_embedded_subst(s, in_dq, check_legacy,    n, i, ch, nxt, sq_end, sq_len, p_end, inner, sd_next, bt_next, bt_inner, unq_code) {
      n = length(s)
      i = 1
      unq_code = ""
      while (i <= n) {
        ch = substr(s, i, 1)
        if (!in_dq && ch == sq) {
          sq_end = skip_sq(s, i + 1, n)
          if (check_legacy) {
            sq_len = (sq_end > i + 1 && substr(s, sq_end - 1, 1) == sq ? sq_end - i - 2 : sq_end - i - 1)
            unq_code = unq_code " " substr(s, i + 1, sq_len) " "
          }
          i = sq_end
          continue
        }
        if (!in_dq && ch == "$" && i + 1 <= n && substr(s, i + 1, 1) == sq) {
          sq_end = skip_ansic_sq(s, i + 2, n)
          if (check_legacy) {
            sq_len = (sq_end > i + 2 && substr(s, sq_end - 1, 1) == sq ? sq_end - i - 3 : sq_end - i - 2)
            unq_code = unq_code " " substr(s, i + 2, sq_len) " "
          }
          i = sq_end
          continue
        }
        if (ch == bs) {
          if (i + 1 <= n) {
            nxt = substr(s, i + 1, 1)
            if (check_legacy) unq_code = unq_code nxt
            i += 2
          } else {
            if (check_legacy) unq_code = unq_code ch
            i++
          }
          continue
        }
        if (ch == dq) {
          if (read_dq_segment(s, i + 1, n)) return 1
          i = DQ_NEXT
          if (check_legacy) unq_code = unq_code " " DQ_VAL " "
          continue
        }
        if (ch == "$") {
          if (scan_dollar(s, i, n, in_dq, check_legacy)) return 1
          sd_next = SD_NEXT
          if (check_legacy) {
            if (sd_next == i + 1) unq_code = unq_code ch
            else unq_code = unq_code " "
          }
          i = sd_next; continue
        }
        if (ch == "`") {
          scan_backtick(s, i + 1, n, in_dq)
          bt_next = BT_NEXT; bt_inner = BT_INNER
          if (scan_line(bt_inner)) return 1
          if (check_legacy) unq_code = unq_code " "
          i = bt_next; continue
        }
        if (!in_dq && is_procsub_at(s, i, n)) {
          p_end = find_closing_cmd_paren(s, i + 2, n, DQ_MODE_ADAPTIVE)
          inner = (p_end <= n ? substr(s, i + 2, p_end - i - 2) : substr(s, i + 2))
          if (scan_line(inner)) return 1
          if (check_legacy) unq_code = unq_code " "
          i = (p_end <= n ? p_end + 1 : n + 1)
          continue
        }
        if (check_legacy) unq_code = unq_code ch
        i++
      }
      if (check_legacy && unq_code != "" && unq_code ~ legacy_sym_re) return 1
      return 0
    }
    function redirect_op_len(s, pos, n,    rest, ch) {
      ch = substr(s, pos, 1)
      if (ch == "&") {
        if (pos + 2 <= n && substr(s, pos, 3) == "&>>") return 3
        if (pos + 1 <= n && substr(s, pos, 2) == "&>") return 2
        return 0
      }
      rest = substr(s, pos)
      if (match(rest, /^[0-9]*(<<<|<<-|<<|>>|<>|>&|<&|>\|)/)) return RLENGTH
      if (match(rest, /^[0-9]*[<>]/)) {
        if (RLENGTH == 1 && pos + 1 <= n && substr(s, pos + 1, 1) == "(") return 0
        return RLENGTH
      }
      return 0
    }
    function read_redirect(s, pos, n,    op_len, i, ch) {
      op_len = redirect_op_len(s, pos, n)
      if (op_len <= 0) { RR_NEXT = pos; RR_HIT = 0; return 0 }
      i = skip_ws(s, pos + op_len, n)
      if (i <= n) {
        ch = substr(s, i, 1)
        if (ch != "#" && (!is_meta(ch) || is_procsub_at(s, i, n))) {
          read_word(s, i, n)
          if (RW_HIT) { RR_NEXT = n + 1; RR_HIT = 1; return 1 }
          i = RW_NEXT
        }
      }
      RR_NEXT = i; RR_HIT = 0
      return 1
    }
    function read_array_literal(s, pos, n,    j, prev_j, ch) {
      j = pos
      while (j <= n) {
        j = skip_ws(s, j, n)
        if (j > n) break
        prev_j = j
        ch = substr(s, j, 1)
        if (ch == ")") { AR_NEXT = j + 1; return 0 }
        if (ch == "#") { AR_NEXT = n + 1; return 0 }
        if (is_meta(ch) && !is_procsub_at(s, j, n)) { AR_NEXT = j; return 0 }
        read_word(s, j, n)
        if (RW_HIT) { AR_NEXT = n + 1; return 1 }
        j = RW_NEXT
        if (j <= prev_j) j = prev_j + 1
      }
      AR_NEXT = n + 1
      return 0
    }
    function read_word(s, pos, n,    i, start, ch, nxt, val, unq_code, quoted, eq_pos, pre_eq_quoted, pre_eq, is_assign, p_end, inner, sd_next, bt_next, bt_inner, ar_next, sub_hit) {
      i = pos; start = pos; val = ""; unq_code = ""; quoted = 0; eq_pos = 0; pre_eq_quoted = 0; sub_hit = 0
      while (i <= n) {
        ch = substr(s, i, 1)
        if (ch == "(" && eq_pos > start && i == eq_pos + 1 && !pre_eq_quoted) {
          pre_eq = substr(s, start, eq_pos - start)
          if (is_valid_assign_lhs(pre_eq)) {
            if (read_array_literal(s, i + 1, n)) { sub_hit = 1; break }
            ar_next = AR_NEXT
            val = val substr(s, i, ar_next - i)
            unq_code = unq_code " "
            i = ar_next
            break
          }
        }
        if (is_ws(ch) || (is_meta(ch) && !is_procsub_at(s, i, n))) break
        if (is_procsub_at(s, i, n)) {
          p_end = find_closing_cmd_paren(s, i + 2, n, DQ_MODE_ADAPTIVE)
          inner = (p_end <= n ? substr(s, i + 2, p_end - i - 2) : substr(s, i + 2))
          if (scan_line(inner)) { sub_hit = 1; break }
          val = val substr(s, i, (p_end <= n ? p_end - i + 1 : n - i + 1))
          unq_code = unq_code " "
          i = (p_end <= n ? p_end + 1 : n + 1)
          continue
        }
        if (ch == sq) {
          quoted = 1
          if (eq_pos == 0) pre_eq_quoted = 1
          for (i++; i <= n; i++) {
            nxt = substr(s, i, 1)
            if (nxt == sq) { i++; break }
            val = val nxt
          }
          unq_code = unq_code " "
          continue
        }
        if (ch == "$" && i + 1 <= n && substr(s, i + 1, 1) == sq) {
          quoted = 1
          if (eq_pos == 0) pre_eq_quoted = 1
          i += 2
          while (i <= n) {
            nxt = substr(s, i, 1)
            if (nxt == bs && i + 1 <= n) { val = val nxt substr(s, i + 1, 1); i += 2; continue }
            if (nxt == sq) { i++; break }
            val = val nxt; i++
          }
          unq_code = unq_code " "
          continue
        }
        if (ch == dq) {
          quoted = 1
          if (eq_pos == 0) pre_eq_quoted = 1
          if (read_dq_segment(s, i + 1, n)) { sub_hit = 1; break }
          val = val DQ_VAL
          unq_code = unq_code " "
          i = DQ_NEXT
          continue
        }
        if (ch == bs) {
          quoted = 1
          if (eq_pos == 0) pre_eq_quoted = 1
          if (i + 1 <= n) {
            nxt = substr(s, i + 1, 1)
            val = val nxt; unq_code = unq_code nxt; i += 2
          } else {
            val = val ch; i++
          }
          continue
        }
        if (ch == "$") {
          if (scan_dollar(s, i, n, 0, 0)) { sub_hit = 1; break }
          sd_next = SD_NEXT
          val = val substr(s, i, sd_next - i)
          if (sd_next == i + 1) unq_code = unq_code ch
          else unq_code = unq_code " "
          i = sd_next
          continue
        }
        if (ch == "`") {
          scan_backtick(s, i + 1, n, 0)
          bt_next = BT_NEXT; bt_inner = BT_INNER
          if (scan_line(bt_inner)) { sub_hit = 1; break }
          val = val substr(s, i, bt_next - i)
          unq_code = unq_code " "
          i = bt_next
          continue
        }
        if (ch == "=" && eq_pos == 0) eq_pos = i
        val = val ch; unq_code = unq_code ch
        i++
      }
      if (i == start && start <= n) i = start + 1
      if (!sub_hit && unq_code != "") {
        if (unq_code ~ legacy_sym_re) sub_hit = 1
        else if (unq_code ~ legacy_newid_re && fn_parens_end(s, i, n) > 0) sub_hit = 1
      }
      is_assign = 0
      if (eq_pos > start && !pre_eq_quoted) {
        pre_eq = substr(s, start, eq_pos - start)
        if (is_valid_assign_lhs(pre_eq)) is_assign = 1
      }
      RW_NEXT = i; RW_RAW = substr(s, start, i - start); RW_VAL = val
      RW_QUOTED = quoted; RW_IS_ASSIGN = is_assign; RW_HIT = sub_hit
      return sub_hit
    }
    function skip_array_literal(s, pos, n, dq_mode,    j, prev_j, ch) {
      j = pos
      while (j <= n) {
        j = skip_ws(s, j, n)
        if (j > n) break
        prev_j = j
        ch = substr(s, j, 1)
        if (ch == ")") return j + 1
        if (ch == "#") return n + 1
        if (is_meta(ch) && !is_procsub_at(s, j, n)) return j
        j = skip_word_pos(s, j, n, dq_mode)
        if (j <= prev_j) j = prev_j + 1
      }
      return n + 1
    }
    function skip_word_pos(s, pos, n, dq_mode,    i, ch, nxt, p_end) {
      i = pos
      while (i <= n) {
        ch = substr(s, i, 1)
        if (ch == "(" && i > pos + 1 && substr(s, i - 1, 1) == "=" && is_valid_assign_lhs(substr(s, pos, i - 1 - pos))) {
          return skip_array_literal(s, i + 1, n, dq_mode)
        }
        if (is_ws(ch) || (is_meta(ch) && !is_procsub_at(s, i, n))) break
        if (is_procsub_at(s, i, n)) {
          p_end = find_closing_cmd_paren(s, i + 2, n, dq_mode)
          i = (p_end <= n ? p_end + 1 : n + 1); continue
        }
        nxt = skip_subst_or_quote(s, i, n, 0, dq_mode)
        if (nxt > 0) { i = nxt; continue }
        i++
      }
      return i
    }
    function match_case_pattern_prefix(s, pos, n,    i, wend, ch) {
      i = pos
      if (i > n) return 0
      ch = substr(s, i, 1)
      if (is_meta(ch) || ch == "#") return 0
      while (i <= n) {
        wend = skip_word_pos(s, i, n, DQ_MODE_ADAPTIVE)
        if (wend <= i) return 0
        i = skip_ws(s, wend, n)
        if (i > n) return 0
        ch = substr(s, i, 1)
        if (ch == ")") return i + 1
        if (ch == "|" && !(i + 1 <= n && (substr(s, i + 1, 1) == "|" || substr(s, i + 1, 1) == "&"))) {
          i = skip_ws(s, i + 1, n)
          if (i > n || is_meta(substr(s, i, 1)) || substr(s, i, 1) == "#") return 0
          continue
        }
        return 0
      }
      return 0
    }
    function next_opt_word(s, pos, n,    i, ch) {
      i = skip_ws(s, pos, n)
      while (i <= n && redirect_op_len(s, i, n) > 0) {
        read_redirect(s, i, n)
        if (RR_HIT) { OPT_START = n + 1; OPT_NEXT = n + 1; OPT_VAL = ""; return -1 }
        i = skip_ws(s, RR_NEXT, n)
      }
      if (i > n) { OPT_START = i; OPT_NEXT = i; OPT_VAL = ""; return 0 }
      ch = substr(s, i, 1)
      if (ch == "#" || (is_meta(ch) && !is_procsub_at(s, i, n))) {
        OPT_START = i; OPT_NEXT = i; OPT_VAL = ""; return 0
      }
      read_word(s, i, n)
      if (RW_HIT) { OPT_START = n + 1; OPT_NEXT = n + 1; OPT_VAL = ""; return -1 }
      OPT_START = i; OPT_NEXT = RW_NEXT; OPT_VAL = RW_VAL
      return 1
    }
    function skip_external_time_options(s, pos, n,    i, st, w_val, w_next, optstr, k, oc, valid, need_arg) {
      i = pos
      while ((st = next_opt_word(s, i, n)) != 0) {
        if (st < 0) { SO_NEXT = n + 1; return 1 }
        i = OPT_START; w_val = OPT_VAL; w_next = OPT_NEXT
        if (w_val == "--") { i = w_next; break }
        if (substr(w_val, 1, 2) == "--") {
          if (w_val == "--append" || w_val == "--portability" || w_val == "--quiet" || w_val == "--verbose" || w_val ~ /^--(format|output)=/) {
            i = w_next; continue
          }
          if (w_val == "--format" || w_val == "--output") {
            i = w_next
            st = next_opt_word(s, i, n)
            if (st < 0) { SO_NEXT = n + 1; return 1 }
            i = (st > 0 ? OPT_NEXT : OPT_START)
            continue
          }
          break
        }
        if (substr(w_val, 1, 1) != "-" || length(w_val) < 2) break
        optstr = substr(w_val, 2); valid = 1; need_arg = 0
        for (k = 1; k <= length(optstr); k++) {
          oc = substr(optstr, k, 1)
          if (oc == "a" || oc == "h" || oc == "l" || oc == "p" || oc == "q" || oc == "v") continue
          if (oc == "f" || oc == "o") { if (k == length(optstr)) need_arg = 1; break }
          valid = 0; break
        }
        if (!valid) break
        i = w_next
        if (need_arg) {
          st = next_opt_word(s, i, n)
          if (st < 0) { SO_NEXT = n + 1; return 1 }
          i = (st > 0 ? OPT_NEXT : OPT_START)
        }
      }
      if (st == 0) i = OPT_START
      SO_NEXT = i
      return 0
    }
    function skip_builtin_options(s, pos, n,    i, st) {
      i = pos
      st = next_opt_word(s, i, n)
      if (st < 0) { SO_NEXT = n + 1; return 1 }
      i = (st > 0 && OPT_VAL == "--" ? OPT_NEXT : OPT_START)
      SO_NEXT = i
      return 0
    }
    function skip_command_options(s, pos, n,    i, st, w_val, w_next, is_probe) {
      i = pos; is_probe = 0
      while ((st = next_opt_word(s, i, n)) != 0) {
        if (st < 0) { SO_NEXT = n + 1; SO_IS_PROBE = 0; return 1 }
        i = OPT_START; w_val = OPT_VAL; w_next = OPT_NEXT
        if (w_val == "--") { i = w_next; break }
        if (w_val ~ /^-[pvV]+$/) { if (w_val ~ /[vV]/) is_probe = 1; i = w_next; continue }
        break
      }
      if (st == 0) i = OPT_START
      SO_NEXT = i; SO_IS_PROBE = is_probe
      return 0
    }
    function skip_exec_options(s, pos, n,    i, st, w_val, w_next, optstr, k, oc, valid, need_arg) {
      i = pos
      while ((st = next_opt_word(s, i, n)) != 0) {
        if (st < 0) { SO_NEXT = n + 1; return 1 }
        i = OPT_START; w_val = OPT_VAL; w_next = OPT_NEXT
        if (w_val == "--") { i = w_next; break }
        if (substr(w_val, 1, 1) != "-" || length(w_val) < 2) break
        optstr = substr(w_val, 2); valid = 1; need_arg = 0
        for (k = 1; k <= length(optstr); k++) {
          oc = substr(optstr, k, 1)
          if (oc == "c" || oc == "l") continue
          if (oc == "a") { if (k == length(optstr)) need_arg = 1; break }
          valid = 0; break
        }
        if (!valid) break
        i = w_next
        if (need_arg) {
          st = next_opt_word(s, i, n)
          if (st < 0) { SO_NEXT = n + 1; return 1 }
          i = (st > 0 ? OPT_NEXT : OPT_START)
        }
      }
      if (st == 0) i = OPT_START
      SO_NEXT = i
      return 0
    }
    function skip_env_options(s, pos, n,    i, st, w_val, w_next, optstr, k, oc, need_arg, options_done) {
      i = pos; options_done = 0
      while ((st = next_opt_word(s, i, n)) != 0) {
        if (st < 0) { SO_NEXT = n + 1; return 1 }
        i = OPT_START; w_val = OPT_VAL; w_next = OPT_NEXT
        if (!options_done) {
          if (w_val == "--") { i = w_next; options_done = 1; continue }
          if (w_val == "-") { i = w_next; continue }
          if (substr(w_val, 1, 2) == "--") {
            i = w_next
            if (index(w_val, "=") > 0) continue
            if (w_val == "--unset" || w_val == "--chdir" || w_val == "--split-string") {
              st = next_opt_word(s, i, n)
              if (st < 0) { SO_NEXT = n + 1; return 1 }
              i = (st > 0 ? OPT_NEXT : OPT_START)
            }
            continue
          }
          if (substr(w_val, 1, 1) == "-" && length(w_val) >= 2) {
            optstr = substr(w_val, 2); need_arg = 0
            for (k = 1; k <= length(optstr); k++) {
              oc = substr(optstr, k, 1)
              if (oc == "u" || oc == "C" || oc == "P" || oc == "S") {
                if (k == length(optstr)) need_arg = 1
                break
              }
            }
            i = w_next
            if (need_arg) {
              st = next_opt_word(s, i, n)
              if (st < 0) { SO_NEXT = n + 1; return 1 }
              i = (st > 0 ? OPT_NEXT : OPT_START)
            }
            continue
          }
          options_done = 1
        }
        if (w_val ~ /^[A-Za-z_][A-Za-z0-9_]*=/) { i = w_next; continue }
        break
      }
      if (st == 0) i = OPT_START
      SO_NEXT = i
      return 0
    }
    function scan_command(s, pos, n, cmd_pos,    w_raw, w_val, w_q, w_assign, kw, base, nxt_pos, fn_end) {
      read_word(s, pos, n)
      if (RW_HIT) { SC_NEXT = n + 1; SC_STATE = "hit"; return 1 }
      w_raw = RW_RAW; w_val = RW_VAL; w_q = RW_QUOTED; w_assign = RW_IS_ASSIGN; nxt_pos = RW_NEXT

      kw = classify_reserved_word(cmd_pos, w_raw, w_q)
      if (kw == "function") {
        fn_end = 0
        nxt_pos = skip_ws(s, nxt_pos, n)
        if (nxt_pos <= n && !is_meta(substr(s, nxt_pos, 1)) && substr(s, nxt_pos, 1) != "#") {
          read_word(s, nxt_pos, n)
          if (RW_HIT) { SC_NEXT = n + 1; SC_STATE = "hit"; return 1 }
          fn_end = fn_parens_end(s, RW_NEXT, n)
          nxt_pos = (fn_end > 0 ? fn_end : RW_NEXT)
        }
        nxt_pos = skip_ws(s, nxt_pos, n)
        SC_NEXT = nxt_pos
        SC_STATE = ((fn_end > 0 || (nxt_pos <= n && substr(s, nxt_pos, 1) == "{")) ? "pipe_cmd" : "args")
        return 0
      }
      if (kw != "") {
        SC_NEXT = nxt_pos; SC_STATE = kw; return 0
      }
      if (cmd_pos >= CMD_SIMPLE && w_assign) {
        SC_NEXT = nxt_pos; SC_STATE = "simple"; return 0
      }
      if (cmd_pos >= CMD_KW && !w_q) {
        fn_end = fn_parens_end(s, nxt_pos, n)
        if (fn_end > 0) { SC_NEXT = fn_end; SC_STATE = "pipe_cmd"; return 0 }
      }
      if (w_val ~ legacy_fn_re) {
        SC_NEXT = n + 1; SC_STATE = "hit"; return 1
      }

      base = basename_of(w_val)
      if (base == "herdr" || base == "herdr-app" || base == "hc") {
        SC_NEXT = n + 1; SC_STATE = "hit"; return 1
      }
      if (base == "time") {
        # External `time` (e.g. /usr/bin/time, "time", re-entered `time time`, or after redirect/assign/!).
        # Executes its target utility (CMD_EXEC) without turning subsequent case/for/if into keywords.
        if (skip_external_time_options(s, nxt_pos, n)) { SC_NEXT = n + 1; SC_STATE = "hit"; return 1 }
        SC_NEXT = SO_NEXT; SC_STATE = "exec"; return 0
      }
      if (w_val == "builtin") {
        if (skip_builtin_options(s, nxt_pos, n)) { SC_NEXT = n + 1; SC_STATE = "hit"; return 1 }
        SC_NEXT = SO_NEXT; SC_STATE = "exec"; return 0
      }
      if (w_val == "command") {
        if (skip_command_options(s, nxt_pos, n)) { SC_NEXT = n + 1; SC_STATE = "hit"; return 1 }
        SC_NEXT = SO_NEXT; SC_STATE = (SO_IS_PROBE ? "args" : "exec"); return 0
      }
      if (w_val == "exec") {
        if (skip_exec_options(s, nxt_pos, n)) { SC_NEXT = n + 1; SC_STATE = "hit"; return 1 }
        SC_NEXT = SO_NEXT; SC_STATE = "exec"; return 0
      }
      if (base == "env") {
        if (skip_env_options(s, nxt_pos, n)) { SC_NEXT = n + 1; SC_STATE = "hit"; return 1 }
        SC_NEXT = SO_NEXT; SC_STATE = "exec"; return 0
      }
      SC_NEXT = nxt_pos; SC_STATE = "args"
      return 0
    }
    function scan_line(s,    n, pos, prev_pos, ch, cmd_pos, allow_bare_pat, after_compound, for_st, subshell_d, case_d, case_st, pat_open, pat_start, boundary, w_raw, w_q, kw, pat_after, inner, st, slen, a_end) {
      n = length(s); pos = 1; cmd_pos = CMD_KW; allow_bare_pat = 1
      after_compound = 0; for_st = FOR_NONE
      subshell_d = 0; case_d = 0; case_st = CASE_NONE; pat_open = 0; pat_start = 0

      while (pos <= n) {
        pos = skip_ws(s, pos, n)
        if (pos > n) break
        prev_pos = pos
        ch = substr(s, pos, 1)
        if (ch == "#") break

        if (case_st == CASE_WORD || case_st == CASE_IN) {
          allow_bare_pat = 0
          if (redirect_op_len(s, pos, n) > 0) {
            read_redirect(s, pos, n)
            if (RR_HIT) return 1
            pos = RR_NEXT; continue
          }
          if (is_meta(ch) && !is_procsub_at(s, pos, n)) { pos++; continue }
          read_word(s, pos, n)
          if (RW_HIT) return 1
          w_raw = RW_RAW; w_q = RW_QUOTED; pos = RW_NEXT
          if (case_st == CASE_WORD) case_st = CASE_IN
          else if (!w_q && w_raw == "in") { case_st = CASE_PAT; pat_open = 0; pat_start = 1 }
          continue
        }

        if (case_st == CASE_PAT) {
          allow_bare_pat = 0
          if (ch == ")") { pos++; case_st = CASE_NONE; pat_open = 0; pat_start = 0; cmd_pos = CMD_KW; after_compound = 0; for_st = FOR_NONE; continue }
          if (ch == "(" && !pat_open && pat_start) { pat_open = 1; pat_start = 0; pos++; continue }
          if (redirect_op_len(s, pos, n) > 0) {
            read_redirect(s, pos, n)
            if (RR_HIT) return 1
            pos = RR_NEXT; continue
          }
          if (is_meta(ch) && !is_procsub_at(s, pos, n)) { pat_start = 0; pos++; continue }
          read_word(s, pos, n)
          if (RW_HIT) return 1
          w_raw = RW_RAW; w_q = RW_QUOTED; pos = RW_NEXT
          if (!w_q && !pat_open && pat_start && w_raw == "esac") {
            if (case_d > 0) case_d--
            case_st = CASE_NONE; pat_open = 0; pat_start = 0; cmd_pos = CMD_ARGS; after_compound = 1
          } else {
            pat_start = 0
          }
          continue
        }

        if (redirect_op_len(s, pos, n) > 0) {
          allow_bare_pat = 0
          if (cmd_pos >= CMD_KW) cmd_pos = CMD_SIMPLE
          read_redirect(s, pos, n)
          if (RR_HIT) return 1
          pos = RR_NEXT; continue
        }

        boundary = BOUNDARY_NONE
        slen = cmd_sep_len(s, pos, n)
        if (slen > 0) {
          if (ch == ";" && slen >= 2) {
            if (case_d > 0) { case_st = CASE_PAT; pat_open = 0; pat_start = 1 }
            allow_bare_pat = 1
          } else {
            allow_bare_pat = 0
          }
          boundary = cmd_sep_next_pos(s, pos, slen)
          pos += slen
        } else if (ch == "(") {
          if ((cmd_pos >= CMD_KW || for_st == FOR_VAR) && pos + 1 <= n && substr(s, pos + 1, 1) == "(") {
            a_end = find_closing_arith_paren_raw(s, pos + 2, n, 0)
            if (a_end < n && substr(s, a_end + 1, 1) == ")") {
              inner = substr(s, pos + 2, a_end - pos - 2)
              if (inner != "" && scan_embedded_subst(inner, 0, 1)) return 1
              pos = a_end + 2; allow_bare_pat = 0; boundary = BOUNDARY_AFTER_COMPOUND
            } else {
              subshell_d++; pos++; allow_bare_pat = 0; boundary = CMD_KW
            }
          } else {
            subshell_d++; pos++; allow_bare_pat = 0; boundary = CMD_KW
          }
        } else if (ch == ")") {
          if (subshell_d > 0) subshell_d--
          pos++; allow_bare_pat = 0; boundary = BOUNDARY_AFTER_COMPOUND
        }
        if (boundary != BOUNDARY_NONE) {
          cmd_pos = (boundary > 0 ? boundary : CMD_ARGS)
          after_compound = (boundary == BOUNDARY_AFTER_COMPOUND ? 1 : 0)
          for_st = FOR_NONE
          continue
        }

        if (cmd_pos == CMD_KW && allow_bare_pat && subshell_d == 0) {
          pat_after = match_case_pattern_prefix(s, pos, n)
          if (pat_after > 0) {
            inner = substr(s, pos, pat_after - pos - 1)
            if (scan_embedded_subst(inner, 0, 0)) return 1
            pos = pat_after; cmd_pos = CMD_KW; allow_bare_pat = 0; after_compound = 0; for_st = FOR_NONE; continue
          }
        }

        allow_bare_pat = 0
        if (cmd_pos != CMD_ARGS) {
          if (scan_command(s, pos, n, cmd_pos)) return 1
          st = SC_STATE; pos = SC_NEXT
          after_compound = 0; for_st = FOR_NONE
          if (st == "case") { case_d++; case_st = CASE_WORD; cmd_pos = CMD_ARGS }
          else if (st == "esac") { if (case_d > 0) case_d--; cmd_pos = CMD_ARGS; after_compound = 1 }
          else if (st == "compound_end") { cmd_pos = CMD_ARGS; after_compound = 1 }
          else if (st == "for") { for_st = FOR_VAR; cmd_pos = CMD_ARGS }
          else if (st == "kw") cmd_pos = CMD_KW
          else if (st == "time_opt") cmd_pos = CMD_TIME_OPT
          else if (st == "after_time") cmd_pos = CMD_AFTER_TIME
          else if (st == "pipe_cmd") cmd_pos = CMD_PIPE_CMD
          else if (st == "simple") cmd_pos = CMD_SIMPLE
          else if (st == "exec") cmd_pos = CMD_EXEC
          else cmd_pos = CMD_ARGS
        } else {
          read_word(s, pos, n)
          if (RW_HIT) return 1
          w_raw = RW_RAW; w_q = RW_QUOTED; pos = RW_NEXT
          if (after_compound) {
            kw = classify_after_compound(w_raw, w_q, case_d)
            after_compound = 0
            if (kw == "kw") cmd_pos = CMD_KW
            else if (kw == "esac") { case_d--; after_compound = 1 }
            else if (kw == "compound_end") after_compound = 1
          } else if (for_st == FOR_VAR) {
            for_st = FOR_IN_OR_DO
          } else if (for_st == FOR_IN_OR_DO) {
            for_st = FOR_NONE
            if (!w_q && w_raw == "do") cmd_pos = CMD_KW
          }
        }
        if (pos <= prev_pos) pos = prev_pos + 1
      }
      return 0
    }
    FNR == 1 {
      if (NR > 1) check_unclosed()
      prev_file = FILENAME
    }
    in_sq_heredoc {
      t = $0
      if (heredoc_strip_tabs) sub(/^\t+/, "", t)
      if (t == heredoc_delim) {
        in_sq_heredoc = 0
        heredoc_delim = ""
        heredoc_strip_tabs = 0
      }
      next
    }
    /^[ \t]*#/ { next }
    /^[ \t]*cat([ \t]+[0-9]*>&[0-9]+)?[ \t]+<<-?[ \t]*'\''[A-Za-z_][A-Za-z0-9_]*'\''([ \t]+[0-9]*>&[0-9]+)?([ \t]+#.*)?[ \t]*$/ {
      line = $0
      sub(/[ \t]+#.*$/, "", line)
      heredoc_strip_tabs = (line ~ /<<-[ \t]*'\''[A-Za-z_][A-Za-z0-9_]*'\''/)
      sub(/^.*<<-?[ \t]*'\''/, "", line)
      sub(/'\''.*$/, "", line)
      heredoc_delim = line
      in_sq_heredoc = 1
      next
    }
    {
      if (scan_line($0)) {
        print FILENAME ":" FNR ": " $0
      }
    }
    END {
      check_unclosed()
      if (unclosed_err) {
        close(err_cmd)
        exit 2
      }
    }
  ' "$@"
}

test_shim_has_no_direct_host_calls() {
  # Q3: The Bash shim must not execute host commands directly.
  # Collaboration and host operations are delegated to Rust.
  # PATH discovery via `command -v` and user-facing preview/help text are allowed.
  local leaks
  leaks=$(scan_direct_host_calls "$REPO_ROOT/scripts/patmat") || {
    fail "host-call scanner failed"
    return 1
  }
  [ -z "$leaks" ] || fail "direct host calls remain in scripts/patmat: $leaks"
}

test_direct_host_call_scanner_fixtures() {
  local bad_lines="$TEST_SANDBOX/bad_host_calls_single_line.sh"
  local bad_multi="$TEST_SANDBOX/bad_host_calls_multiline.sh"
  local good="$TEST_SANDBOX/good_host_calls.sh"
  local unclosed="$TEST_SANDBOX/unclosed_heredoc.sh"
  local hits rc=0

  cat >"$bad_lines" <<'EOF_BAD_LINES' || return 1
herdr agent list
herdr pane report-metadata w1:p1
hc  send t2 hello
hc	send t2 hello
hc close t2
herdr-app version
exec hc run codex
command herdr agent list
command -- herdr agent list
if hc connect; then
if (hc connect); then
! (herdr agent list)
if ! (hc send t2 hi); then
out=$(herdr agent list)
true && hc send t2 hello
(hc send t2 hi)
(herdr)
HC_AGENT=1
HERDR_ENV=1 herdr agent list
FOO=1 BAR=2 hc send t2 hi
FOO="a b" herdr agent list
FOO="a \"b\" c" herdr agent list
FOO='a b' hc send t2 hi
PATMAT_SHIM_PATH="$self" exec herdr agent list
{ herdr agent list; }
if { hc connect; }; then
env hc send t2 hi
env -i -u FOO BAR=1 herdr agent list
/usr/bin/env hc send t2 hi
command -p herdr agent list
command -p -- hc send t2 hi
/usr/local/bin/herdr agent list
./hc send t2 hi
"$HERDR_DIR/herdr" agent list
\herdr agent list
</dev/null herdr agent list
2>/dev/null hc send t2 hi
<<<hi hc connect
exec 2>/dev/null herdr agent list
2>&1 hc connect
2> "$log file" herdr agent list
env - herdr agent list
env -iu FOO herdr agent list
exec -afake herdr agent list
"/usr/bin/env" hc send t2 hi
case "$cmd" in who) hc connect ;; esac
cat <(hc connect)
echo x | tee >(herdr agent list)
time herdr agent list
builtin command hc connect
"/Applications/My Tools/hc" send t2 hi
printf '%s' "$(hc connect)"
command -v hc && hc connect
echo hi > "$(hc connect)"
out=`herdr agent list`
who) hc connect ;;
echo "$(echo case in)" && hc connect
echo "$(case "$a" in (esac) hc connect ;; esac)"
echo "$(case a in ($(case a in (a) echo a ;; esac)) hc connect ;; esac)"
x=$((hc connect); true)
x=$((hc connect); (true))
env "FOO=1" hc send t2 hi
env "PATH=$MOCK_BIN:$PATH" herdr agent list
env -- "FOO=1" hc connect
env --default-signal hc connect
env --ignore-signal hc connect
env --block-signal hc connect
env --default-signal=INT hc connect
env -u hc "FOO=1" 2>/dev/null herdr agent list
if (true) then hc connect; fi
if { true; } then hc connect; fi
if false; then (echo ok) else hc connect; fi
for x do hc connect; done
f () { hc connect; }
hosts=(herdr "$(hc connect)")
local hosts=(<(hc connect))
hosts=(herdr hc); hc connect
a[0]=/usr/bin/hc hc connect
echo "${UNSET:-'$(hc connect)'}"
echo $(( HC_AGENT + 1 ))
echo "${#HC_AGENT}"
"herdr_call" arg
new_id () { echo 1; }
echo "${UNSET:-'${X:-$(hc connect)}'}"
hc connect && herdr agent list
echo "$(a=(case x in); echo ok)" && hc connect
echo "$(local a=(case x in); echo ok)" && hc connect
echo "$(a+=(case x in); a[0]=(case x in); echo ok)" && hc connect
echo "$(( ${Y:-'} ))" && hc connect
echo "$(( 0 + ${UNSET:-'$(hc connect)} ))"
echo "$(echo "$(( ${Y:-'} ))")" && hc connect
echo "${X:-$(( ${Y:-'} ))}" && hc connect
echo "$(( $(echo ')') + 1 ))" && hc connect
echo "$(( ")" ))" && hc connect
echo "$(time -p case "$a" in a) hc connect;; esac)"
echo "$(time -p case "$a" in (a) hc connect;; esac)"
echo "$(time -- case x in)" && hc connect
echo "$(time -p -p case x in)" && hc connect
X=1; echo $(( ${X/a/'$(hc connect)'} ))
echo $(( 0 + '$(hc connect)' ))
echo $(( 0 + $'$(hc connect)' ))
echo $(( 0 + ${X:-'$(hc connect)'} ))
echo $(( '$HC_AGENT' + 1 ))
echo $(( '${HC_AGENT}' + 1 ))
time -- case x in; hc connect
time -p -p case x in; hc connect
time "-p" case x in; hc connect
echo "$(time -- case x in; hc connect)"
echo "$(time -p -p case x in; hc connect)"
echo "$(time "-p" case x in)" && hc connect
echo "$(time -p -- case x in)" && hc connect
"time" -p case x in; hc connect
/usr/bin/time -p case x in; hc connect
echo "$("time" -p case x in)" && hc connect
echo "$(/usr/bin/time -p case x in)" && hc connect
time -p hc connect
/usr/bin/time hc connect
"/usr/bin/time" -p hc connect
echo "$(time 2>/dev/null case x in)" && hc connect
echo "$(time -p 2>/dev/null case x in)" && hc connect
echo "$(2>/dev/null case x in)" && hc connect
time 2>/dev/null case x in; hc connect
time -p 2>/dev/null case x in; hc connect
2>/dev/null case x in; hc connect
time 2>/dev/null hc connect
time -p 2>/dev/null hc connect
FOO=1 case x in; hc connect
echo "$(FOO=1 case x in)" && hc connect
FOO=1 hc connect
echo "$(time time case x in)" && hc connect
echo "$(time -p time case x in)" && hc connect
time time case x in; hc connect
time -p time case x in; hc connect
time time hc connect
time -p time hc connect
echo "$(! time case x in)" && hc connect
! time case x in; hc connect
! time hc connect
echo $(( '"' + '$(hc connect)' ))
X=0; echo $(( ${X:-'"'} + '$(hc connect)' ))
echo "$(( '"' + '$(hc connect)' ))"
(echo $(( '))' ))); hc connect
echo "$(echo $(( '))' )))" && hc connect
X=0; echo "${X:-'"'}"; hc connect
X=0; echo "${X:-'"'}"; echo } && hc connect
X=0; Y=0; echo "${X:-"${Y:-'"'}"}"; hc connect
echo "$(echo "${X:-'"'}")" && hc connect
unset X; echo $(( ${X:-HC_AGENT} + 1 ))
unset X; echo $(( ${X:-"HC_AGENT"} + 1 ))
unset X; echo "$(( ${X:-HC_AGENT} + 1 ))"
X=1; echo $(( ${X/1/HC_AGENT} + 1 ))
echo "$(true | ! case x in)" && hc connect
echo "$(! ! case x in)" && hc connect
echo "$(time ! ! case x in)" && hc connect
echo "$(time ! case "$a" in a) hc connect;; esac)"
echo "$(time -p ! case "$a" in a) hc connect;; esac)"
echo "$( (( case + in )) )" && hc connect
(( case + in )); hc connect
(( HC_AGENT + 1 ))
(( 'HC_AGENT' ))
(( $(hc connect) ))
for (( case = 0; case < 1; case++ )) do hc connect; done
echo "$(for (( case = 0; case < 1; case++ )) do echo ok; done)" && hc connect
select x do hc connect; break; done
echo "${X:-'a}"'}" && hc connect
unset X; echo "${X:-'a}"'$(hc connect)}"
echo "$(( '))"' + $(hc connect) ))"
(echo "$(( '))."' ))"); hc connect
echo "$(echo "$(( '))"' ))")" && hc connect
echo "$(time then case x in)" && hc connect
echo "$(time -p then case x in)" && hc connect
echo "$(! then case x in)" && hc connect
echo "$(true | then case x in)" && hc connect
echo "$(time then time case x in)" && hc connect
echo "$(time function f case x in)" && hc connect
echo "$(time f() case x in)" && hc connect
echo "$(time f() time case x in x) echo ok;; esac)" && hc connect
echo "$("f"() case x in)" && hc connect
echo "$(case x in)" && hc connect
a[i]=1 hc connect
a[0+1]=1 hc connect
echo "$(a[i]=(case x in); echo ok)" && hc connect
echo "${!HC_AGENT}"
echo "${a[HC_AGENT]}"
echo "${X:HC_AGENT:1}"
echo "${X:0:HC_AGENT}"
echo "${X: -HC_AGENT:1}"
time function f { hc connect; }
echo $(( ${Y:-'} )) && hc connect
echo $(( ' + $(hc connect) ))
X=abcd; echo ${X:'$(hc connect)':1}
X=abcd; echo ${X:$'$(hc connect)':1}
echo "${@:HC_AGENT:1}"
echo "${1:HC_AGENT:1}"
echo "$(case x in a|)" && hc connect
echo "$(case x in a;)" && hc connect
for (( i=0; i<1; i++ )) { hc connect; }
echo "${X:-$(echo $(( ${Y:-'} )))}" && hc connect
echo ${X:-$(( ${Y:-'} ))} && hc connect
EOF_BAD_LINES

  local bad_line line_hits line_count=0
  while IFS= read -r bad_line; do
    [ -n "$bad_line" ] || continue
    line_count=$((line_count + 1))
    line_hits=$(printf '%s\n' "$bad_line" | scan_direct_host_calls -) || {
      fail "scanner unexpectedly failed on single-line bad fixture #$line_count: $bad_line"
      return 1
    }
    [ -n "$line_hits" ] || {
      fail "scanner missed forbidden host-call line #$line_count: $bad_line"
      return 1
    }
    assert_eq "-:1: $bad_line" "$line_hits" \
      "scanner must emit exact single match line for fixture #$line_count: $bad_line" || return 1
  done <"$bad_lines"
  assert_eq "199" "$line_count" "expected 199 single-line forbidden host-call fixtures" || return 1

  cat >"$bad_multi" <<'EOF_BAD_MULTI' || return 1
herdr agent prompt w1:p1 <<'EOF_INNER'
body text
EOF_INNER
bash <<'EOF'
herdr agent list
HC_AGENT=1
EOF
sh <<'EOF_SH'
hc send t2 hi
EOF_SH
echo ok # <<'EOF'
herdr agent list
EOF_BAD_MULTI

  hits=$(scan_direct_host_calls "$bad_multi") || {
    fail "scanner unexpectedly failed on multi-line bad fixture"
    return 1
  }
  local expected_multi
  expected_multi=$(printf '%s\n' \
    "$bad_multi:1: herdr agent prompt w1:p1 <<'EOF_INNER'" \
    "$bad_multi:5: herdr agent list" \
    "$bad_multi:6: HC_AGENT=1" \
    "$bad_multi:9: hc send t2 hi" \
    "$bad_multi:12: herdr agent list")
  assert_eq "$expected_multi" "$hits" "multi-line/heredoc bad fixture must match exact forbidden lines" || return 1

  cat >"$good" <<'EOF_GOOD' || return 1
command -v herdr >/dev/null
command -v hc >/dev/null
command -V herdr >/dev/null
command -p -v hc >/dev/null
command -pv herdr >/dev/null
command -vp hc >/dev/null
if ! command -v hc; then
  printf 'Run herdr agent list to inspect agents\n'
  printf 'herdr server reload-config\n'
  printf 'neither herdr nor the Herdr app (hc) found on PATH\n'
fi
# hc send is forbidden here
has_herdr=1
HERDR_BIN=/usr/local/bin/herdr
app="$HOME/.config/herdr-app"
msg="{\"message\":\"neither herdr nor the Herdr app (hc) found on PATH\"}"
local cfg=${HERDR_CONFIG_PATH:-$HOME/.config/herdr/config.toml}
env -u hc true
env -iu hc /bin/true
exec -a hc true
printf 'example; hc connect\n'
printf '$(hc connect)'
printf '%s' "example && herdr agent list"
echo ok # example && hc connect
echo foo \; hc connect
printf foo >&hc
2>/dev/null command -v hc
printf '%s' "$(command -v herdr)"
case "$cmd" in hc) printf 'help\n' ;; esac
case "$cmd" in (hc) printf 'help\n' ;; esac
printf 'legacy HC_AGENT note\n'
echo ok # HC_AGENT=1
x=$(( hc + 1 ))
cat <<'EOF_HELP'
  patmat selftest --host <herdr|hc|all>
  herdr agent list
EOF_HELP
cat <<-'EOF_TAB'
  herdr agent list
	EOF_TAB
cat >&2 <<'EOF_FD_BEFORE'
  herdr agent list
EOF_FD_BEFORE
cat <<'EOF_FD_AFTER' >&2
  hc send t2 hi
EOF_FD_AFTER
cat <<'EOF_COMMENT' # help text
  herdr agent list
EOF_COMMENT
echo "$(echo case in)" && echo hc
echo "$(case "$a" in (esac) echo hc ;; esac)"
echo "$(case a in ($(case a in (a) echo a ;; esac)) echo hc ;; esac)"
x=$(( (hc + 1) * 2 ))
x=$((echo hc); (true))
env "FOO=/usr/bin/hc" true
env -- "FOO=1" echo hc
"FOO=1" hc connect
env --default-signal echo hc
env --ignore-signal=INT true hc
env --block-signal hc-tool hc
if (true) then echo hc; fi
if { true; } then echo hc; fi
if false; then (echo ok) else echo hc; fi
for x do echo hc; done
for x in do hc; do echo "$x"; done
f () { echo hc; }
hosts=(herdr hc)
local hosts=(herdr hc)
a[0]=/usr/bin/hc
echo HC"${sep}"_AGENT
echo host"xyz"_agent
echo "${UNSET:-<(hc connect)}"
echo ${UNSET:-'$(hc connect)'}
hosts=(herdr hc) echo hc
echo "${UNSET:-'\$(hc connect)'}"
echo $(( HC_AGENT_X + 1 ))
echo "${#HC_AGENT_X}"
printf "%s" "herdr_call"
new_id_extra () { echo 1; }
echo "new_id ()"
hosts=('$(hc connect)' hc)
echo "$(a=(case x in); echo ok)" && echo hc
echo "$(local a=(case x in); echo ok)" && echo hc
echo "$(a+=(case x in); a[0]=(case x in); echo ok)" && echo hc
echo "$(( ${Y:-'} ))" && echo hc
echo "$(( 0 + ${UNSET:-'\$(hc connect)} ))"
echo "$(echo "$(( ${Y:-'} ))")" && echo hc
echo "${X:-$(( ${Y:-'} ))}" && echo hc
echo "$(( $(echo '$(hc connect)') + 1 ))" && echo hc
echo "$(( ")" ))" && echo hc
echo "$(time -p case "$a" in a) echo hc;; esac)"
echo "$(time -p case "$a" in (a) echo hc;; esac)"
echo "$(time -- case x in)" && echo hc
echo "$(time -p -p case x in)" && echo hc
echo $(( 0 + ${X:-'\$(hc connect)'} ))
echo $(( '$HC_AGENT_X' + 1 ))
X=1; echo $(( ${X/a/'$(echo hc)'} ))
echo $(( 0 + '$(echo hc)' ))
echo $(( 0 + $'$(echo hc)' ))
time -- case x in; echo hc
time -p -p case x in; echo hc
time "-p" case x in; echo hc
echo "$(time "-p" case x in)" && echo hc
echo "$(time -p -- case x in)" && echo hc
"time" -p case x in; echo hc
/usr/bin/time -p case x in; echo hc
time -p echo hc
/usr/bin/time -p echo hc
/usr/bin/time -o hc true
echo "$(time 2>/dev/null case x in)" && echo hc
echo "$(time -p 2>/dev/null case x in)" && echo hc
echo "$(2>/dev/null case x in)" && echo hc
time 2>/dev/null case x in; echo hc
2>/dev/null case x in; echo hc
time 2>/dev/null echo hc
time -p 2>/dev/null command -v hc
FOO=1 case x in; echo hc
echo "$(FOO=1 case x in)" && echo hc
echo "$(time time case x in)" && echo hc
echo "$(time -p time case x in)" && echo hc
time time case x in; echo hc
time -p time case x in; echo hc
time time echo hc
echo "$(! time case x in)" && echo hc
! time case x in; echo hc
echo $(( '"' + '$(echo hc)' ))
X=0; echo $(( ${X:-'"'} + '$(echo hc)' ))
echo "$(( '"' + '$(echo hc)' ))"
(echo $(( '))' ))); echo hc
echo "$(echo $(( '))' )))" && echo hc
X=0; echo "${X:-'"'}"; echo hc
X=0; echo "${X:-'"'}"; echo } && echo hc
X=0; Y=0; echo "${X:-"${Y:-'"'}"}"; echo hc
echo "$(echo "${X:-'"'}")" && echo hc
unset X; echo $(( ${X:-HC_AGENT_X} + 1 ))
unset X; echo $(( ${X:-"HC_AGENT_X"} + 1 ))
echo "${X:-HC_AGENT}"
echo ${X:-HC_AGENT}
echo "$(true | ! case x in)" && echo hc
echo "$(! ! case x in)" && echo hc
echo "$(time ! ! case x in)" && echo hc
echo "$(time ! case "$a" in a) echo hc;; esac)"
echo "$(time -p ! case "$a" in a) echo hc;; esac)"
echo "$( (( case + in )) )" && echo hc
(( case + in )); echo hc
(( HC_AGENT_X + 1 ))
(( 'HC_AGENT_X' ))
(( '$(hc connect)' ))
for (( case = 0; case < 1; case++ )) do echo hc; done
echo "$(for (( case = 0; case < 1; case++ )) do echo ok; done)" && echo hc
select x do echo hc; break; done
select x in do hc; do echo "$x"; break; done
echo "${X:-'a}"'}" && echo hc
echo "$(( '))"' + $(echo hc) ))"
(echo "$(( '))."' ))"); echo hc
echo "$(echo "$(( '))"' ))")" && echo hc
echo "$(time then case x in)" && echo hc
echo "$(time -p then case x in)" && echo hc
echo "$(! then case x in)" && echo hc
echo "$(true | then case x in)" && echo hc
echo "$(time function f case x in)" && echo hc
echo "$(time f() case x in x) echo ok;; esac)" && echo hc
echo "$("f"() case x in)" && echo hc
echo "$(case x in)" && echo hc
a[i]=/usr/bin/hc
echo "$(a[i]=(case x in); echo ok)" && echo hc
echo "${!HC_AGENT_X}"
echo "${a[HC_AGENT_X]}"
echo "${X:HC_AGENT_X:1}"
echo "${X:0:HC_AGENT_X}"
echo "${X:+HC_AGENT}"
time function f { echo hc; }
echo $(( ${Y:-'} )) && echo hc
X=abcd; echo ${X:'$(echo hc)':1}
echo "${@:HC_AGENT_X:1}"
echo "${1:HC_AGENT_X:1}"
echo "$(case x in a|)" && echo hc
echo "$(case x in a;)" && echo hc
for (( i=0; i<1; i++ )) { echo hc; }
echo "${X:-$(echo $(( ${Y:-'} )))}" && echo hc
echo ${X:-$(( ${Y:-'} ))} && echo hc
EOF_GOOD

  hits=$(scan_direct_host_calls "$good") || {
    fail "scanner unexpectedly failed on good fixture"
    return 1
  }
  [ -z "$hits" ] || {
    fail "scanner false-positived on allowed patterns: $hits"
    return 1
  }

  hits=$(scan_direct_host_calls "$good" "$bad_lines") || {
    fail "scanner unexpectedly failed on multi-file fixture"
    return 1
  }
  assert_eq "$bad_lines:1: herdr agent list" "$(head -1 <<<"$hits")" "multi-file scan must report per-file FNR line numbers" || return 1

  cat >"$unclosed" <<'EOF_UNCLOSED' || return 1
cat <<'EOF_NEVER'
herdr agent list
EOF_UNCLOSED

  rc=0
  scan_direct_host_calls "$unclosed" >/dev/null 2>&1 || rc=$?
  assert_eq "2" "$rc" "unclosed single-quoted heredoc must fail closed instead of skipping to EOF" || return 1

  local cross_hits="" cross_err=""
  rc=0
  cross_hits=$(scan_direct_host_calls "$unclosed" "$bad_multi" 2>"$TEST_SANDBOX/scanner.err") || rc=$?
  assert_eq "2" "$rc" "cross-file scan with unclosed heredoc must exit 2" || return 1
  assert_eq "$expected_multi" "$cross_hits" "cross-file scan after unclosed heredoc must still report subsequent file hits" || return 1
  cross_err=$(cat "$TEST_SANDBOX/scanner.err") || return 1
  assert_contains "$cross_err" "$unclosed" "cross-file unclosed heredoc diagnostic must name the offending file" || return 1
}

test_bilingual_readme_mcp_and_ledger_contracts() {
  local ordinary_names mgmt_names ordinary_count mgmt_count
  ordinary_names=$(awk '
    /^pub const ORDINARY_TOOL_NAMES:/ { on = 1; next }
    on && /^\];/ { exit }
    on {
      line = $0
      while (match(line, /"[a-z_]+"/)) {
        print substr(line, RSTART + 1, RLENGTH - 2)
        line = substr(line, RSTART + RLENGTH)
      }
    }
  ' "$REPO_ROOT/crates/patmat/src/mcp.rs" | sort -u)
  mgmt_names=$(awk '
    /^pub const MANAGEMENT_TOOL_NAMES:/ {
      line = $0
      while (match(line, /"[a-z_]+"/)) {
        print substr(line, RSTART + 1, RLENGTH - 2)
        line = substr(line, RSTART + RLENGTH)
      }
      if ($0 ~ /\];/) exit
      on = 1; next
    }
    on && /^\];/ { exit }
    on {
      line = $0
      while (match(line, /"[a-z_]+"/)) {
        print substr(line, RSTART + 1, RLENGTH - 2)
        line = substr(line, RSTART + RLENGTH)
      }
    }
  ' "$REPO_ROOT/crates/patmat/src/mcp.rs" | sort -u)

  ordinary_count=$(printf '%s\n' "$ordinary_names" | wc -l | tr -d ' ')
  mgmt_count=$(printf '%s\n' "$mgmt_names" | wc -l | tr -d ' ')
  assert_eq "16" "$ordinary_count" "ORDINARY_TOOL_NAMES must contain 16 tools"
  assert_eq "3" "$mgmt_count" "MANAGEMENT_TOOL_NAMES must contain 3 tools"

  local f content readme_ordinary readme_mgmt
  for f in "$REPO_ROOT/README.md" "$REPO_ROOT/README.zh-CN.md"; do
    content=$(cat "$f")

    # Ordinary in-host MCP bullet list must match ORDINARY_TOOL_NAMES 1-to-1 (exact set, not just count).
    readme_ordinary=$(awk '
      /^### .*\(`patmat mcp`\)|^### .*（`patmat mcp`）/ { in_sec = 1; next }
      in_sec && /^### / { exit }
      in_sec && /^- `/ {
        line = $0
        while (match(line, /`[a-z_]+`/)) {
          print substr(line, RSTART + 1, RLENGTH - 2)
          line = substr(line, RSTART + RLENGTH)
        }
      }
    ' "$f" | sort -u)
    assert_eq "$ordinary_names" "$readme_ordinary" "$(basename "$f") ordinary MCP tool set must match ORDINARY_TOOL_NAMES (16 tools)"
    assert_not_contains "$content" "9 ordinary tools" "$(basename "$f") must not claim 9 ordinary tools"
    assert_not_contains "$content" "9 个普通工具" "$(basename "$f") must not claim 9 ordinary tools"

    # Management MCP tool list must match MANAGEMENT_TOOL_NAMES 1-to-1 (strictly 3 tools).
    readme_mgmt=$(awk '
      /--manage --client/ {
        line = $0
        # Keep only the tool-list clause after the bold **3 ...** label and before the parenthetical note.
        sub(/^.*\*\*3[^*]*\*\*/, "", line)
        p1 = index(line, "(")
        p2 = index(line, "（")
        cut = 0
        if (p1 > 0 && p2 > 0) cut = (p1 < p2 ? p1 : p2)
        else if (p1 > 0) cut = p1
        else if (p2 > 0) cut = p2
        if (cut > 0) line = substr(line, 1, cut - 1)
        while (match(line, /`[a-z_]+`/)) {
          print substr(line, RSTART + 1, RLENGTH - 2)
          line = substr(line, RSTART + RLENGTH)
        }
      }
    ' "$f" | sort -u)
    assert_eq "$mgmt_names" "$readme_mgmt" "$(basename "$f") management MCP tool set must match MANAGEMENT_TOOL_NAMES (3 tools)"

    # Preserve Phase 1 historical evidence while linking Phase 2 #34 acceptance ledger.
    assert_contains "$content" "8dd8ab2" "$(basename "$f") must preserve Phase 1 historical candidate 8dd8ab2"
    assert_contains "$content" "docs/verification/issue-20-phase1-acceptance.md" "$(basename "$f") must preserve Phase 1 acceptance ledger link"
    assert_contains "$content" "docs/verification/issue-34-phase2-acceptance.md" "$(basename "$f") must link Phase 2 #34 acceptance ledger"
  done
}

test_docs_log_socket_cli_and_ledger_contracts() {
  local rust_log_fields log_field_count privacy_doc trouble_doc ledger_doc
  rust_log_fields=$(awk '
    /let line = json!\(\{/ { on = 1; next }
    on && /\}\);/ { exit }
    on && /"[a-z_]+":/ {
      line = $0
      gsub(/^[^"]*"|".*$/, "", line)
      if (line != "") print line
    }
  ' "$REPO_ROOT/crates/patmat/src/sys.rs" | sort -u)
  log_field_count=$(printf '%s\n' "$rust_log_fields" | wc -l | tr -d ' ')
  assert_eq "10" "$log_field_count" "sys.rs append_redacted_log must emit 10 fields"

  privacy_doc=$(cat "$REPO_ROOT/docs/privacy-and-retention.md")
  trouble_doc=$(cat "$REPO_ROOT/docs/troubleshooting.md")
  ledger_doc=$(cat "$REPO_ROOT/docs/verification/issue-34-phase2-acceptance.md")

  # Exact 10-field daemon log schema must match sys.rs in both privacy-and-retention.md and troubleshooting.md.
  local privacy_log_fields trouble_log_fields
  privacy_log_fields=$(awk '
    /logs\/daemon\.log/ {
      line = $0
      sub(/^.*10-field operational diagnostics \(/, "", line)
      sub(/\).*$/, "", line)
      while (match(line, /`[a-z_]+`/)) {
        print substr(line, RSTART + 1, RLENGTH - 2)
        line = substr(line, RSTART + RLENGTH)
      }
      exit
    }
  ' "$REPO_ROOT/docs/privacy-and-retention.md" | sort -u)
  trouble_log_fields=$(awk '
    /logs\/daemon\.log/ {
      line = $0
      sub(/^.*10-field diagnostics:[[:space:]]*/, "", line)
      sub(/\).*$/, "", line)
      while (match(line, /`[a-z_]+`/)) {
        print substr(line, RSTART + 1, RLENGTH - 2)
        line = substr(line, RSTART + RLENGTH)
      }
      exit
    }
  ' "$REPO_ROOT/docs/troubleshooting.md" | sort -u)
  assert_eq "$rust_log_fields" "$privacy_log_fields" "docs/privacy-and-retention.md daemon.log fields must match sys.rs 10-field schema"
  assert_eq "$rust_log_fields" "$trouble_log_fields" "docs/troubleshooting.md daemon.log fields must match sys.rs 10-field schema"
  assert_not_contains "$privacy_doc" "9-field" "docs/privacy-and-retention.md must not claim 9-field log schema"
  assert_not_contains "$trouble_doc" "9-field" "docs/troubleshooting.md must not claim 9-field log schema"

  # Socket path, permissions, locks, billable commands, and backup retention in docs/privacy-and-retention.md.
  assert_contains "$privacy_doc" "/private/tmp/patmat-<uid>/patmatd.sock" "privacy doc must record real runtime socket path"
  assert_contains "$privacy_doc" "0600" "privacy doc must record 0600 socket/lock permissions"
  assert_contains "$privacy_doc" "0700" "privacy doc must record 0700 runtime dir permissions"
  assert_contains "$privacy_doc" "daemon.lock" "privacy doc must list daemon.lock"
  assert_contains "$privacy_doc" "spawn.lock" "privacy doc must list spawn.lock"
  assert_not_contains "$privacy_doc" ".local/state/patmat/daemon.sock" "privacy doc must not list stale daemon.sock path"
  assert_contains "$privacy_doc" "patmat steer" "privacy doc billable commands must include patmat steer"
  assert_contains "$privacy_doc" "patmat answer" "privacy doc billable commands must include patmat answer"
  assert_contains "$privacy_doc" "max_migration_backups" "privacy doc must document max_migration_backups"
  assert_contains "$privacy_doc" "backups/install/" "privacy doc must note backups/install/ is never pruned"
  local rust_default_backups
  rust_default_backups=$(awk '/^pub const DEFAULT_RETENTION_MAX_MIGRATION_BACKUPS:/ { gsub(/[^0-9]/, "", $NF); print $NF; exit }' "$REPO_ROOT/crates/patmat-core/src/config.rs")
  assert_contains "$privacy_doc" "max_migration_backups = $rust_default_backups" "privacy doc default max_migration_backups must match patmat-core config.rs ($rust_default_backups)"

  # Troubleshooting startup guidance, wait syntax, Phase 2 dsh status, and interrupted exit 14.
  assert_not_contains "$trouble_doc" "run \`patmat daemon status\` or \`patmat doctor\` (active mode) to start it" "troubleshooting doc must not instruct starting daemon with daemon status"
  assert_contains "$trouble_doc" "patmat result <ask_id> --wait 60" "troubleshooting doc must use valid result <ask_id> --wait 60 syntax"
  assert_not_contains "$trouble_doc" "patmat result --wait <ask_id>" "troubleshooting doc must not use invalid result --wait <ask_id> syntax"
  assert_not_contains "$trouble_doc" "Ordinary \`spawn dsh\` is disabled in Phase 1" "troubleshooting doc must reflect Phase 2 dsh spawn status"
  assert_contains "$trouble_doc" "| \`interrupted\` | \`14\` | \`terminal\` |" "troubleshooting doc must document interrupted exit 14 terminal recovery"

  # #34 acceptance ledger §8.2 checklist must not instruct starting service with `daemon status` and must preserve 622c4af provenance.
  local sec82
  sec82=$(awk '
    /^### 8\.2 / { in_sec = 1 }
    in_sec && /^---/ { exit }
    in_sec { print }
  ' "$REPO_ROOT/docs/verification/issue-34-phase2-acceptance.md")
  [ -n "$sec82" ] || fail "failed to extract section 8.2 from issue-34-phase2-acceptance.md"
  if grep -Eiq 'start[[:space:]]+`?patmat daemon status' <<<"$sec82"; then
    fail "#34 ledger section 8.2 must not instruct starting daemon via daemon status"
  fi
  assert_contains "$sec82" "patmat doctor --no-start" "#34 ledger §8.2 must include passive patmat doctor --no-start"
  assert_contains "$sec82" "\`patmat doctor\`" "#34 ledger §8.2 must include active patmat doctor to start daemon"
  assert_contains "$sec82" "patmat daemon status --json" "#34 ledger §8.2 must include passive patmat daemon status --json"
  assert_contains "$sec82" "patmat me" "#34 ledger §8.2 must include in-host patmat me"
  assert_contains "$sec82" "PATMAT_REF" "#34 ledger §8.2 must bind target checkout / PATMAT_REF"
  assert_contains "$sec82" "./scripts/patmat" "#34 ledger §8.2 must use ./scripts/patmat after uninstall"
  assert_contains "$sec82" "daemon stop" "#34 ledger §8.2 must stop daemon before --purge-data"
  assert_contains "$ledger_doc" "622c4af4e1b481165a7e5c023cfd20a7e6267823" "#34 ledger must preserve 622c4af provenance"
  assert_contains "$ledger_doc" "PENDING_USER_ENV" "#34 ledger must preserve PENDING_USER_ENV status"
  assert_contains "$ledger_doc" "UNVERIFIED" "#34 ledger must preserve UNVERIFIED status"

  # Verify relative local Markdown links inside docs/privacy-and-retention.md and docs/troubleshooting.md resolve cleanly.
  local doc_file doc_targets dt doc_missing=""
  for doc_file in "$REPO_ROOT/docs/privacy-and-retention.md" "$REPO_ROOT/docs/troubleshooting.md"; do
    doc_targets=$(awk '
      {
        line = $0
        while (match(line, /\]\([^)]+\)/)) {
          raw = substr(line, RSTART + 2, RLENGTH - 3)
          line = substr(line, RSTART + RLENGTH)
          if (raw ~ /^(https?:|mailto:|#)/) continue
          sub(/#.*/, "", raw)
          if (raw != "") print raw
        }
      }
    ' "$doc_file")
    for dt in $doc_targets; do
      [ -e "$REPO_ROOT/docs/$dt" ] || doc_missing="${doc_missing}$(basename "$doc_file")->$dt "
    done
  done
  [ -z "$doc_missing" ] || fail "Broken relative Markdown links in docs/: $doc_missing"

  # Verify documented CLI examples parse cleanly with patmat-rs (without starting daemon or touching host).
  local bin="${PATMAT_BIN:-$PATMAT}"
  local result_examples ex_line rc result_example_count=0
  result_examples=$(awk '
    {
      line = $0
      while (match(line, /`patmat result [^`]+`/)) {
        cmd = substr(line, RSTART + 1, RLENGTH - 2)
        print cmd
        line = substr(line, RSTART + RLENGTH)
      }
    }
  ' "$REPO_ROOT/docs/troubleshooting.md" | sort -u)
  while IFS= read -r ex_line; do
    [ -n "$ex_line" ] || continue
    result_example_count=$((result_example_count + 1))
    ex_line=${ex_line#patmat }
    ex_line=${ex_line//<ask_id>/web-0123456789abcdef0123456789abcdef}
    ex_line=${ex_line//<name>/review-codex}
    ex_line=${ex_line//<N>/1}
    local argv
    IFS=' ' read -r -a argv <<<"$ex_line"
    rc=0
    "$bin" "${argv[@]}" </dev/null >/dev/null 2>&1 || rc=$?
    assert_eq "3" "$rc" "documented CLI example 'patmat $ex_line' must pass CLI parsing (expect exit 3 not_in_host, not exit 2 usage)"
  done <<<"$result_examples"
  [ "$result_example_count" -ge 3 ] || fail "expected at least 3 documented patmat result examples in docs/troubleshooting.md, found $result_example_count"

  # Negative control: old broken syntax `patmat result --wait <ask_id>` must be rejected at parse time with exit 2.
  rc=0
  "$bin" result --wait web-0123456789abcdef0123456789abcdef </dev/null >/dev/null 2>&1 || rc=$?
  assert_eq "2" "$rc" "invalid 'patmat result --wait <ask_id>' must fail CLI parsing with exit 2"

  # Other key documented CLI examples must also pass CLI arg parsing cleanly without starting a daemon.
  rc=0
  "$bin" who -- --literal </dev/null >/dev/null 2>&1 || rc=$?
  assert_eq "3" "$rc" "documented 'patmat who -- --literal' must pass CLI parsing (exit 3 not_in_host)"

  rc=0
  "$bin" spawn codex -- --model o3 </dev/null >/dev/null 2>&1 || rc=$?
  assert_eq "3" "$rc" "documented 'patmat spawn codex -- --model o3' must pass CLI parsing (exit 3 not_in_host)"

  rc=0
  "$bin" me </dev/null >/dev/null 2>&1 || rc=$?
  assert_eq "3" "$rc" "documented 'patmat me' must pass CLI parsing (exit 3 not_in_host)"

  rc=0
  "$bin" ask peer-a --wait 60 <<<"Goal: verify documented CLI syntax" >/dev/null 2>&1 || rc=$?
  assert_eq "3" "$rc" "documented 'patmat ask peer-a --wait 60' must pass CLI parsing (exit 3 not_in_host)"

  local absent_rt="$TEST_SANDBOX/absent-rt"
  rc=0
  PATMAT_SOCKET="$absent_rt/d.sock" "$bin" daemon status --json </dev/null >/dev/null 2>&1 || rc=$?
  assert_eq "4" "$rc" "documented 'patmat daemon status --json' must pass CLI parsing and report daemon_unavailable (exit 4) passively"
  [ ! -e "$absent_rt" ] || fail "patmat daemon status --json must perform zero directory writes when runtime dir is absent (STD-1)"
  [ ! -S "$PATMAT_SOCKET" ] || fail "patmat daemon status --json must never start the daemon"

  rc=0
  HOME="$MOCK_HOME" PATH="$(mock_path)" "$bin" doctor --no-start --json </dev/null >/dev/null 2>&1 || rc=$?
  if [ "$rc" -eq 2 ]; then
    fail "documented 'patmat doctor --no-start --json' failed CLI argument parsing (exit 2)"
  fi
  [ ! -S "$PATMAT_SOCKET" ] || fail "patmat doctor --no-start --json must never start the daemon"

  local hsub
  for hsub in result presets uninstall; do
    rc=0
    "$bin" "$hsub" --help </dev/null >/dev/null 2>&1 || rc=$?
    assert_eq "0" "$rc" "documented 'patmat $hsub --help' must exit 0"
  done
  rc=0
  "$bin" daemon status --help </dev/null >/dev/null 2>&1 || rc=$?
  assert_eq "0" "$rc" "documented 'patmat daemon status --help' must exit 0"
}

echo "Running static lint & cross-file contract tests..."
run_test "bash32_and_set_u_static_lint" test_bash32_and_set_u_static_lint
run_test "cli_usage_and_main_dispatch_sync" test_cli_usage_and_main_dispatch_sync
run_test "mcp_schema_and_runtime_contract_sync" test_mcp_schema_and_runtime_contract_sync
run_test "cross_file_hc_and_mod_js_parity" test_cross_file_hc_and_mod_js_parity
run_test "shim_has_no_direct_host_calls" test_shim_has_no_direct_host_calls
run_test "direct_host_call_scanner_fixtures" test_direct_host_call_scanner_fixtures
run_test "pointer_skill_and_markdown_links" test_pointer_skill_and_markdown_links
run_test "bilingual_readme_mcp_and_ledger_contracts" test_bilingual_readme_mcp_and_ledger_contracts
run_test "docs_log_socket_cli_and_ledger_contracts" test_docs_log_socket_cli_and_ledger_contracts

printf 'contract tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
