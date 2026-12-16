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
  # Phase 2 exposes 15 ordinary tools (Phase 1 9 tools + #21 `me` + #23 `list_presets` + #28 `peek` + #29 `steer`/`stop` + #30 `answer`).
  jq -e '
    length == 15 and
    any(.[]; .name == "me" and (.inputSchema.properties | length == 0)) and
    any(.[]; .name == "who" and .inputSchema.properties.query.type == "string" and .inputSchema.properties.scope.type == "string" and .inputSchema.properties.peers.type == "boolean" and .inputSchema.properties.mine.type == "boolean" and .inputSchema.properties.orphans.type == "boolean") and
    any(.[]; .name == "dismiss" and .inputSchema.properties.reservation_id.type == "string") and
    any(.[]; .name == "card" and .inputSchema.properties.remember.type == "boolean" and .inputSchema.properties.forget.type == "boolean") and
    any(.[]; .name == "doctor" and .inputSchema.properties.no_start.type == "boolean") and
    any(.[]; .name == "ask" and .inputSchema.properties.wait_seconds.type == "integer") and
    any(.[]; .name == "get_result" and .inputSchema.properties.wait_seconds.type == "integer" and .inputSchema.properties.operation_id.type == "string" and .inputSchema.properties.child.type == "string" and .inputSchema.properties.turn.type == "integer") and
    any(.[]; .name == "list_presets" and .inputSchema.properties.scope.type == "string" and .inputSchema.properties.validate.type == "boolean") and
    any(.[]; .name == "peek" and .inputSchema.required == ["child"] and .inputSchema.properties.child.type == "string" and .inputSchema.properties.lines.type == "integer" and .inputSchema.properties.lines.default == 30 and .inputSchema.properties.lines.maximum == 200) and
    any(.[]; .name == "answer" and .inputSchema.required == ["child","prompt_id","choice"] and .inputSchema.properties.child.type == "string" and .inputSchema.properties.prompt_id.type == "string" and .inputSchema.properties.choice.type == "string" and (.inputSchema.properties | has("keys") | not) and (.inputSchema.properties | has("raw_keys") | not)) and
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
  assert_not_contains "$enum_kinds" "dsh" "dsh must remain excluded from spawn.kind.enum per Q25"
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

echo "Running static lint & cross-file contract tests..."
run_test "bash32_and_set_u_static_lint" test_bash32_and_set_u_static_lint
run_test "cli_usage_and_main_dispatch_sync" test_cli_usage_and_main_dispatch_sync
run_test "mcp_schema_and_runtime_contract_sync" test_mcp_schema_and_runtime_contract_sync
run_test "cross_file_hc_and_mod_js_parity" test_cross_file_hc_and_mod_js_parity
run_test "host_calls_stay_in_the_host_adapter" test_host_calls_stay_in_the_host_adapter
run_test "pointer_skill_and_markdown_links" test_pointer_skill_and_markdown_links

printf 'contract tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
