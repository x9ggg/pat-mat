#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

tree_fingerprint() {
  local dir=$1
  if [ ! -d "$dir" ]; then
    printf 'ABSENT\n'
    return 0
  fi
  (
    cd "$dir"
    find . -mindepth 1 | LC_ALL=C sort | while IFS= read -r p; do
      if [ -L "$p" ]; then
        printf 'L %s -> %s\n' "$p" "$(readlink "$p")"
      elif [ -d "$p" ]; then
        printf 'D %s\n' "$p"
      elif [ -f "$p" ]; then
        printf 'F %s %s\n' "$p" "$(cksum "$p" | awk '{print $1 ":" $2}')"
      fi
    done
  )
}

test_unbuilt_uninstall_preview_left_in_place_and_purge_data() {
  local checkout="$TEST_SANDBOX/unbuilt-33"
  mkdir -p "$checkout/scripts" "$checkout/mods/patmat" "$MOCK_HOME/.config/patmat" "$MOCK_HOME/.local/state/patmat"
  cp "$REPO_ROOT/SKILL.md" "$checkout/SKILL.md"
  cp "$REPO_ROOT/scripts/patmat" "$checkout/scripts/patmat"
  chmod +x "$checkout/scripts/patmat"
  cp "$REPO_ROOT/mods/patmat/main.js" "$checkout/mods/patmat/main.js"
  cp "$REPO_ROOT/mods/patmat/mod.json" "$checkout/mods/patmat/mod.json"
  printf 'schema_version = 1\n[retention]\nnotice_days = 14\n' >"$MOCK_HOME/.config/patmat/config.toml"
  printf 'state-marker\n' >"$MOCK_HOME/.local/state/patmat/daemon.log"

  local before
  before=$(tree_fingerprint "$MOCK_HOME")

  local out
  out=$(HOME="$MOCK_HOME" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$MOCK_HOME/.config/patmat" \
    PATMAT_STATE_DIR="$MOCK_HOME/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run)
  assert_contains "$out" "Left in place:" "unbuilt uninstall --dry-run prints Left in place"
  assert_contains "$out" ".config/patmat" "unbuilt preview lists config dir"
  assert_contains "$out" ".local/state/patmat" "unbuilt preview lists state dir"
  assert_contains "$out" "patmat uninstall --purge-data" "unbuilt preview documents explicit purge switch"

  local jout
  jout=$(HOME="$MOCK_HOME" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$MOCK_HOME/.config/patmat" \
    PATMAT_STATE_DIR="$MOCK_HOME/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run --json)
  assert_eq "true" "$(printf '%s' "$jout" | jq -r '.ok')" "unbuilt uninstall --dry-run --json ok"
  assert_eq "false" "$(printf '%s' "$jout" | jq -r '.data.purge_data')" "default uninstall purge_data=false"
  assert_eq "true" "$(printf '%s' "$jout" | jq -r '.data.left_in_place | length > 0')" "left_in_place populated"

  local pjout
  pjout=$(HOME="$MOCK_HOME" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$MOCK_HOME/.config/patmat" \
    PATMAT_STATE_DIR="$MOCK_HOME/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --purge-data --dry-run --json)
  assert_eq "true" "$(printf '%s' "$pjout" | jq -r '.ok')" "unbuilt uninstall --purge-data --dry-run --json ok"
  assert_eq "true" "$(printf '%s' "$pjout" | jq -r '.data.purge_data')" "purge_data=true in preview JSON"

  local rc=0
  HOME="$MOCK_HOME" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    "$checkout/scripts/patmat" install --purge-data --dry-run >/dev/null 2>&1 || rc=$?
  assert_eq "2" "$rc" "install --purge-data rejected with exit 2"

  local after
  after=$(tree_fingerprint "$MOCK_HOME")
  assert_eq "$before" "$after" "unbuilt uninstall previews are strictly zero-write"
}

test_shim_subcommand_help_pointer_budget_and_doctor_reference() {
  local ptr ptr_bytes
  ptr=$(HOME="$MOCK_HOME" "$PATMAT" pointer)
  ptr_bytes=$(printf '%s' "$ptr" | wc -c | tr -d ' ')
  if [ "$ptr_bytes" -gt 500 ]; then
    fail "pointer_text exceeded 500B budget: ${ptr_bytes}B"
  fi

  local out
  out=$(HOME="$MOCK_HOME" "$PATMAT" pointer --help)
  assert_contains "$out" "patmat pointer" "pointer --help prints usage"

  out=$(HOME="$MOCK_HOME" "$PATMAT" version --help)
  assert_contains "$out" "patmat version" "version --help prints usage"

  out=$(HOME="$MOCK_HOME" "$PATMAT" install --help)
  assert_contains "$out" "--dry-run" "install --help prints --dry-run"

  out=$(HOME="$MOCK_HOME" "$PATMAT" uninstall --help)
  assert_contains "$out" "--purge-data" "uninstall --help prints --purge-data"
  assert_contains "$out" "Left in place:" "uninstall --help explains Left in place"

  out=$(HOME="$MOCK_HOME" "$PATMAT" doctor --help)
  assert_contains "$out" "--no-start" "doctor --help prints --no-start"

  out=$(HOME="$MOCK_HOME" "$PATMAT" ask --help </dev/null)
  assert_contains "$out" "<<'EOF'" "ask --help documents heredoc stdin body"

  out=$(HOME="$MOCK_HOME" "$PATMAT" help)
  assert_contains "$out" "docs/privacy-and-retention.md" "top-level help points to privacy doc"
  assert_contains "$out" "docs/troubleshooting.md" "top-level help points to troubleshooting doc"

  # Doctor --no-start emits on-demand troubleshooting reference when checks warn/fail.
  local doc_rc=0
  out=$(HOME="$MOCK_HOME" "$PATMAT" doctor --no-start --json 2>/dev/null) || doc_rc=$?
  if [ "$doc_rc" -ne 0 ] && [ "$doc_rc" -ne 1 ]; then
    fail "unexpected doctor exit code: $doc_rc"
  fi
  local doc_ref
  doc_ref=$(printf '%s' "$out" | jq -r '.data.troubleshooting_doc // empty')
  if [ -z "$doc_ref" ]; then
    fail "expected doctor --no-start --json to populate data.troubleshooting_doc"
  fi
  if [ ! -f "$doc_ref" ]; then
    fail "doctor troubleshooting_doc path does not exist: $doc_ref"
  fi
  assert_contains "$doc_ref" "docs/troubleshooting.md" "doctor troubleshooting_doc points to docs/troubleshooting.md"

  # Standalone privacy/retention and troubleshooting docs exist with key boundaries.
  if [ ! -f "$REPO_ROOT/docs/privacy-and-retention.md" ]; then
    fail "missing docs/privacy-and-retention.md"
  fi
  if [ ! -f "$REPO_ROOT/docs/troubleshooting.md" ]; then
    fail "missing docs/troubleshooting.md"
  fi
  assert_contains "$(cat "$REPO_ROOT/docs/privacy-and-retention.md")" "[retention]" "privacy doc includes [retention] section"
  assert_contains "$(cat "$REPO_ROOT/docs/privacy-and-retention.md")" "Left in place:" "privacy doc explains Left in place"
  assert_contains "$(cat "$REPO_ROOT/docs/troubleshooting.md")" "Layer 1:" "troubleshooting doc covers doctor layers"
}

printf 'Running retention, uninstall, and help Bash tests...\n'
run_test "unbuilt_uninstall_preview_left_in_place_and_purge_data" test_unbuilt_uninstall_preview_left_in_place_and_purge_data
run_test "shim_subcommand_help_pointer_budget_and_doctor_reference" test_shim_subcommand_help_pointer_budget_and_doctor_reference
printf 'retention & help tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
