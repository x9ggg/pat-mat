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
    ' "$f")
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
  ' "$REPO_ROOT/scripts/patmat")
  [ -z "$arith_cmd_hits" ] || fail "Unsafe standalone (( )) lint failed: $arith_cmd_hits"

  # Detect unguarded "${arr[@]}" expansions on arrays initialized empty as arr=() within the same function.
  local set_u_hits
  set_u_hits=$(awk '
    /^[[:space:]]*#/ { next }
    /^[a-zA-Z_][a-zA-Z0-9_]*\(\)[[:space:]]*\{/ { delete empty_arr }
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
  ' "$REPO_ROOT/scripts/patmat")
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

test_host_calls_stay_in_the_host_adapter() {
  # Q3: All collaboration commands (who, card, ask, reply, tell, spawn, dismiss) are migrated to
  # the resident Rust daemon; scripts/patmat must contain ZERO direct host collaboration paths.
  local f="$REPO_ROOT/scripts/patmat" leaks
  leaks=$(awk '
    /^[[:space:]]*#/ { next }
    /herdr_call|hc_call|hc_get_agent|host_roster|host_agent|host_deliver|host_self|find_codex_pane|HC_AGENT|new_id\(|herdr agent |hc send |hc connect|hc run / { print FILENAME ":" NR ": " $0 }
  ' "$f")
  [ -z "$leaks" ] || fail "direct host collaboration calls remain in scripts/patmat: $leaks"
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
run_test "host_calls_stay_in_the_host_adapter" test_host_calls_stay_in_the_host_adapter
run_test "pointer_skill_and_markdown_links" test_pointer_skill_and_markdown_links
run_test "bilingual_readme_mcp_and_ledger_contracts" test_bilingual_readme_mcp_and_ledger_contracts
run_test "docs_log_socket_cli_and_ledger_contracts" test_docs_log_socket_cli_and_ledger_contracts

printf 'contract tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
