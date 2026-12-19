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

  local out rc=0
  out=$(HOME="$MOCK_HOME" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$MOCK_HOME/.config/patmat" \
    PATMAT_STATE_DIR="$MOCK_HOME/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run) || rc=$?
  assert_eq "0" "$rc" "unbuilt uninstall --dry-run exits 0"
  assert_contains "$out" "Left in place:" "unbuilt uninstall --dry-run prints Left in place"
  assert_contains "$out" ".config/patmat" "unbuilt preview lists config dir"
  assert_contains "$out" ".local/state/patmat" "unbuilt preview lists state dir"
  assert_contains "$out" "patmat uninstall --purge-data" "unbuilt preview documents explicit purge switch"

  local jout
  rc=0
  jout=$(HOME="$MOCK_HOME" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$MOCK_HOME/.config/patmat" \
    PATMAT_STATE_DIR="$MOCK_HOME/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run --json) || rc=$?
  assert_eq "0" "$rc" "unbuilt uninstall --dry-run --json exits 0"
  assert_eq "true" "$(printf '%s' "$jout" | jq -r '.ok')" "unbuilt uninstall --dry-run --json ok"
  assert_eq "false" "$(printf '%s' "$jout" | jq -r '.data.purge_data')" "default uninstall purge_data=false"
  assert_eq "true" "$(printf '%s' "$jout" | jq -r '.data.left_in_place | length > 0')" "left_in_place populated"

  local pjout
  rc=0
  pjout=$(HOME="$MOCK_HOME" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$MOCK_HOME/.config/patmat" \
    PATMAT_STATE_DIR="$MOCK_HOME/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --purge-data --dry-run --json) || rc=$?
  assert_eq "0" "$rc" "unbuilt uninstall --purge-data --dry-run --json exits 0"
  assert_eq "true" "$(printf '%s' "$pjout" | jq -r '.ok')" "unbuilt uninstall --purge-data --dry-run --json ok"
  assert_eq "true" "$(printf '%s' "$pjout" | jq -r '.data.purge_data')" "purge_data=true in preview JSON"

  rc=0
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
  assert_contains "$(cat "$REPO_ROOT/docs/privacy-and-retention.md")" "938b06b" "privacy doc documents known Phase 1 digest migration rule"
  assert_contains "$(cat "$REPO_ROOT/docs/privacy-and-retention.md")" "desktop_app_configs" "privacy doc documents external desktop_app_configs reminder"
  assert_contains "$(cat "$REPO_ROOT/docs/troubleshooting.md")" "Layer 1:" "troubleshooting doc covers doctor layers"
  assert_contains "$(cat "$REPO_ROOT/docs/troubleshooting.md")" "after_start.state=failed" "troubleshooting doc distinguishes no-prompt post_start_once state"
  assert_contains "$(cat "$REPO_ROOT/docs/troubleshooting.md")" "error_code=not_ready" "troubleshooting doc distinguishes no-prompt post_start_once error_code"
  assert_contains "$(cat "$REPO_ROOT/docs/troubleshooting.md")" "PATMAT_INSTALL_STATE_DIR" "troubleshooting doc notes unbuilt purge preview override rejection"
  assert_contains "$(cat "$REPO_ROOT/docs/troubleshooting.md")" "test-support" "troubleshooting doc notes production builds require test-support for PATMAT_INSTALL_STATE_DIR"
  assert_contains "$(cat "$REPO_ROOT/docs/troubleshooting.md")" "active_management_pairings" "troubleshooting doc distinguishes non-purge active_management_pairings from purge desktop_app_configs"
}

setup_no_jq_bin() {
  local dir="$TEST_SANDBOX/no-jq-bin"
  NO_JQ_BIN=""
  rm -rf "$dir" || return 1
  mkdir -p "$dir" || return 1
  local cmd target
  for cmd in env sh bash dirname basename readlink git cat rm mkdir sed tr grep awk pwd ls head tail wc cut chmod stat; do
    target=$(command -v "$cmd" 2>/dev/null || true)
    if [ -n "$target" ]; then
      ln -sf "$target" "$dir/$cmd" || return 1
    fi
  done
  if PATH="$dir" command -v jq >/dev/null 2>&1; then
    fail "no-jq-bin PATH unexpectedly still resolves jq"
    return 1
  fi
  NO_JQ_BIN="$dir"
}

assert_desktop_reminder_json() {
  local doc=$1 label=$2
  assert_eq "true" "$(jq -r '.ok' <<<"$doc")" "$label: ok=true"
  assert_eq "uninstall" "$(jq -r '.data.mode' <<<"$doc")" "$label: mode=uninstall"
  assert_eq "true" "$(jq -r '.data.purge_data' <<<"$doc")" "$label: purge_data=true"
  assert_eq "basic" "$(jq -r '.data.preview_level' <<<"$doc")" "$label: preview_level=basic"
  assert_eq "true" "$(jq -r '.data.left_in_place | any(.category == "desktop_app_configs")' <<<"$doc")" "$label: desktop_app_configs present"
  assert_eq "desktop app configs" "$(jq -r '.data.left_in_place[] | select(.category=="desktop_app_configs") | .label' <<<"$doc")" "$label: label matches Rust"
  assert_eq "external Desktop MCP configs" "$(jq -r '.data.left_in_place[] | select(.category=="desktop_app_configs") | .path' <<<"$doc")" "$label: path matches Rust"
  assert_eq "false" "$(jq -r '.data.left_in_place[] | select(.category=="desktop_app_configs") | .present' <<<"$doc")" "$label: present=false"
  assert_eq "unavailable" "$(jq -r '.data.left_in_place[] | select(.category=="desktop_app_configs") | .completeness' <<<"$doc")" "$label: completeness=unavailable"
  assert_eq "false" "$(jq -r '.data.left_in_place[] | select(.category=="desktop_app_configs") | has("count")' <<<"$doc")" "$label: count must not be fabricated"
  assert_contains "$(jq -r '.data.left_in_place[] | select(.category=="desktop_app_configs") | .next_step' <<<"$doc")" "patmat-manage" "$label: next_step mentions patmat-manage"
  assert_eq "true" "$(jq -r '.data.left_in_place | any(.category == "repository")' <<<"$doc")" "$label: repository entry retained"
}

assert_no_desktop_reminder_json() {
  local doc=$1 label=$2
  assert_eq "true" "$(jq -r '.ok' <<<"$doc")" "$label: ok=true"
  assert_eq "true" "$(jq -r '.data.purge_data' <<<"$doc")" "$label: purge_data=true"
  assert_eq "false" "$(jq -r '.data.left_in_place | any(.category == "desktop_app_configs")' <<<"$doc")" "$label: desktop_app_configs must be absent"
  assert_eq "true" "$(jq -r '.data.left_in_place | any(.category == "repository")' <<<"$doc")" "$label: repository entry retained"
}

run_unbuilt_purge_trio() {
  local checkout=$1 no_jq_bin=$2 home_dir=$3 cfg_dir=$4 state_dir=$5
  TRIO_JQ=""
  TRIO_NOJQ=""
  TRIO_TXT=""
  local out_jq out_nojq out_txt
  out_jq=$(PATH="$(mock_path)" HOME="$home_dir" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$cfg_dir" PATMAT_STATE_DIR="$state_dir" \
    "$checkout/scripts/patmat" uninstall --purge-data --dry-run --json) || return $?
  out_nojq=$(PATH="$no_jq_bin" HOME="$home_dir" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$cfg_dir" PATMAT_STATE_DIR="$state_dir" \
    "$checkout/scripts/patmat" uninstall --purge-data --dry-run --json) || return $?
  out_txt=$(PATH="$(mock_path)" HOME="$home_dir" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$cfg_dir" PATMAT_STATE_DIR="$state_dir" \
    "$checkout/scripts/patmat" uninstall --purge-data --dry-run) || return $?
  TRIO_JQ="$out_jq"
  TRIO_NOJQ="$out_nojq"
  TRIO_TXT="$out_txt"
}

test_unbuilt_purge_preview_matrix_jq_no_jq_and_text() {
  local checkout="$TEST_SANDBOX/unbuilt-matrix"
  mkdir -p "$checkout/scripts" "$checkout/mods/patmat"
  cp "$REPO_ROOT/SKILL.md" "$checkout/SKILL.md"
  cp "$REPO_ROOT/scripts/patmat" "$checkout/scripts/patmat"
  chmod +x "$checkout/scripts/patmat"
  cp "$REPO_ROOT/mods/patmat/main.js" "$checkout/mods/patmat/main.js"
  cp "$REPO_ROOT/mods/patmat/mod.json" "$checkout/mods/patmat/mod.json"

  local NO_JQ_BIN=""
  setup_no_jq_bin || { fail "setup_no_jq_bin failed"; return 1; }
  local no_jq_bin="$NO_JQ_BIN"
  local TRIO_JQ="" TRIO_NOJQ="" TRIO_TXT=""
  local rc=0

  # 1. Empty environment (no config/state dirs at all) -> NO desktop_app_configs reminder.
  local h_empty="$TEST_SANDBOX/home-empty"
  mkdir -p "$h_empty"
  local fp_before
  fp_before=$(tree_fingerprint "$h_empty")
  run_unbuilt_purge_trio "$checkout" "$no_jq_bin" "$h_empty" "$h_empty/.config/patmat" "$h_empty/.local/state/patmat" \
    || { fail "empty env: unbuilt purge trio failed"; return 1; }
  assert_no_desktop_reminder_json "$TRIO_JQ" "empty/jq"
  assert_no_desktop_reminder_json "$TRIO_NOJQ" "empty/no-jq"
  assert_contains "$TRIO_TXT" "Left in place:" "empty/text: Left in place header"
  assert_contains "$TRIO_TXT" "repository checkout" "empty/text: repository checkout"
  assert_not_contains "$TRIO_TXT" "desktop app configs" "empty/text: no desktop_app_configs reminder"
  assert_eq "$fp_before" "$(tree_fingerprint "$h_empty")" "empty env: zero writes"

  # 2. credentials/-only (no DB, no WAL) -> conservative desktop_app_configs reminder across all 3 paths.
  local h_cred="$TEST_SANDBOX/home-cred"
  mkdir -p "$h_cred/.local/state/patmat/credentials"
  printf 'opaque-token\n' >"$h_cred/.local/state/patmat/credentials/claude-desktop.token"
  fp_before=$(tree_fingerprint "$h_cred")
  run_unbuilt_purge_trio "$checkout" "$no_jq_bin" "$h_cred" "$h_cred/.config/patmat" "$h_cred/.local/state/patmat" \
    || { fail "cred-only env: unbuilt purge trio failed"; return 1; }
  assert_desktop_reminder_json "$TRIO_JQ" "cred-only/jq"
  assert_desktop_reminder_json "$TRIO_NOJQ" "cred-only/no-jq"
  assert_contains "$TRIO_TXT" "desktop app configs" "cred-only/text: desktop app configs"
  assert_contains "$TRIO_TXT" "external Desktop MCP configs" "cred-only/text: path"
  assert_contains "$TRIO_TXT" "unavailable" "cred-only/text: unavailable"
  assert_contains "$TRIO_TXT" "patmat-manage" "cred-only/text: next step"
  assert_eq "$fp_before" "$(tree_fingerprint "$h_cred")" "cred-only env: zero writes"

  # 3. DB-only (state.sqlite3 present; no WAL, no credentials/) -> desktop_app_configs reminder.
  local h_db="$TEST_SANDBOX/home-db"
  mkdir -p "$h_db/.local/state/patmat"
  printf 'placeholder-db\n' >"$h_db/.local/state/patmat/state.sqlite3"
  fp_before=$(tree_fingerprint "$h_db")
  run_unbuilt_purge_trio "$checkout" "$no_jq_bin" "$h_db" "$h_db/.config/patmat" "$h_db/.local/state/patmat" \
    || { fail "db-only env: unbuilt purge trio failed"; return 1; }
  assert_desktop_reminder_json "$TRIO_JQ" "db-only/jq"
  assert_desktop_reminder_json "$TRIO_NOJQ" "db-only/no-jq"
  assert_contains "$TRIO_TXT" "desktop app configs" "db-only/text: desktop app configs"
  assert_contains "$TRIO_TXT" "external Desktop MCP configs" "db-only/text: path"
  assert_eq "$fp_before" "$(tree_fingerprint "$h_db")" "db-only env: zero writes"

  # 4. WAL-only (state.sqlite3-wal present; no state.sqlite3, no credentials/) -> desktop_app_configs reminder,
  #    and non-purge preview never falsely says "no active pairings found".
  local h_wal="$TEST_SANDBOX/home-wal"
  mkdir -p "$h_wal/.local/state/patmat"
  printf 'wal-bytes\n' >"$h_wal/.local/state/patmat/state.sqlite3-wal"
  fp_before=$(tree_fingerprint "$h_wal")
  run_unbuilt_purge_trio "$checkout" "$no_jq_bin" "$h_wal" "$h_wal/.config/patmat" "$h_wal/.local/state/patmat" \
    || { fail "wal-only env: unbuilt purge trio failed"; return 1; }
  assert_desktop_reminder_json "$TRIO_JQ" "wal-only/jq"
  assert_desktop_reminder_json "$TRIO_NOJQ" "wal-only/no-jq"
  assert_contains "$TRIO_TXT" "desktop app configs" "wal-only/text: desktop app configs"
  local wal_nonpurge_jq wal_nonpurge_nojq wal_nonpurge_txt
  rc=0
  wal_nonpurge_jq=$(PATH="$(mock_path)" HOME="$h_wal" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$h_wal/.config/patmat" PATMAT_STATE_DIR="$h_wal/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run --json) || rc=$?
  assert_eq "0" "$rc" "wal-only non-purge jq exits 0"
  rc=0
  wal_nonpurge_nojq=$(PATH="$no_jq_bin" HOME="$h_wal" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$h_wal/.config/patmat" PATMAT_STATE_DIR="$h_wal/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run --json) || rc=$?
  assert_eq "0" "$rc" "wal-only non-purge no-jq exits 0"
  rc=0
  wal_nonpurge_txt=$(PATH="$(mock_path)" HOME="$h_wal" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$h_wal/.config/patmat" PATMAT_STATE_DIR="$h_wal/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run) || rc=$?
  assert_eq "0" "$rc" "wal-only non-purge text exits 0"
  assert_eq "unavailable" "$(jq -r '.data.left_in_place[] | select(.category=="active_management_pairings") | .completeness' <<<"$wal_nonpurge_jq")" "wal-only non-purge jq completeness=unavailable"
  assert_eq "unavailable" "$(jq -r '.data.left_in_place[] | select(.category=="active_management_pairings") | .completeness' <<<"$wal_nonpurge_nojq")" "wal-only non-purge no-jq completeness=unavailable"
  assert_not_contains "$wal_nonpurge_txt" "no active pairings found" "wal-only non-purge text must not say no active pairings found"
  assert_eq "$fp_before" "$(tree_fingerprint "$h_wal")" "wal-only env: zero writes"

  # 5a. Symlinked config_dir AND data_state_dir -> B3 symlink-only unlink wording (NEVER permanently deleted)
  #     + F5(a) desktop_app_configs reminder across jq, no-jq, and plain text.
  local h_sym="$TEST_SANDBOX/home-sym"
  local ext_cfg="$TEST_SANDBOX/external-dotfiles/patmat-config"
  local ext_state="$TEST_SANDBOX/external-dotfiles/patmat-state"
  mkdir -p "$h_sym/.config" "$h_sym/.local/state" "$ext_cfg" "$ext_state"
  printf 'schema_version = 1\n' >"$ext_cfg/config.toml"
  printf 'db-bytes\n' >"$ext_state/state.sqlite3"
  ln -s "$ext_cfg" "$h_sym/.config/patmat"
  ln -s "$ext_state" "$h_sym/.local/state/patmat"
  local fp_sym_home fp_ext_cfg fp_ext_state
  fp_sym_home=$(tree_fingerprint "$h_sym")
  fp_ext_cfg=$(tree_fingerprint "$ext_cfg")
  fp_ext_state=$(tree_fingerprint "$ext_state")

  run_unbuilt_purge_trio "$checkout" "$no_jq_bin" "$h_sym" "$h_sym/.config/patmat" "$h_sym/.local/state/patmat" \
    || { fail "symlink-dirs: unbuilt purge trio failed"; return 1; }
  local doc_tag doc_val cfg_sum st_sum
  for doc_tag in jq no-jq; do
    if [ "$doc_tag" = "jq" ]; then
      doc_val=$TRIO_JQ
    else
      doc_val=$TRIO_NOJQ
    fi
    assert_desktop_reminder_json "$doc_val" "symlink-dirs/$doc_tag"
    assert_eq "true" "$(jq -r '.data.items[] | select(.id=="personal:config") | .preserves_symlink' <<<"$doc_val")" "symlink-dirs/$doc_tag: config preserves_symlink"
    assert_eq "$ext_cfg" "$(jq -r '.data.items[] | select(.id=="personal:config") | .target' <<<"$doc_val")" "symlink-dirs/$doc_tag: config target"
    cfg_sum=$(jq -r '.data.items[] | select(.id=="personal:config") | .summary' <<<"$doc_val")
    assert_contains "$cfg_sum" "unlink" "symlink-dirs/$doc_tag: config summary explains unlink"
    assert_contains "$cfg_sum" "external target directory preserved" "symlink-dirs/$doc_tag: config summary preserves target"
    assert_not_contains "$cfg_sum" "permanently" "symlink-dirs/$doc_tag: config summary must not claim permanent deletion"

    assert_eq "true" "$(jq -r '.data.items[] | select(.id=="personal:state") | .preserves_symlink' <<<"$doc_val")" "symlink-dirs/$doc_tag: state preserves_symlink"
    assert_eq "$ext_state" "$(jq -r '.data.items[] | select(.id=="personal:state") | .target' <<<"$doc_val")" "symlink-dirs/$doc_tag: state target"
    assert_contains "$(jq -r '.data.left_in_place[] | select(.category=="desktop_app_configs") | .next_step' <<<"$doc_val")" "external state target directory" "symlink-dirs/$doc_tag: desktop next_step reminds about external target credentials"
    st_sum=$(jq -r '.data.items[] | select(.id=="personal:state") | .summary' <<<"$doc_val")
    assert_contains "$st_sum" "unlink" "symlink-dirs/$doc_tag: state summary explains unlink"
    assert_contains "$st_sum" "external target directory preserved" "symlink-dirs/$doc_tag: state summary preserves target"
    assert_not_contains "$st_sum" "permanently" "symlink-dirs/$doc_tag: state summary must not claim permanent deletion"
  done
  assert_contains "$TRIO_TXT" "unlink symlinked patmat config directory only (external target directory preserved) [target=$ext_cfg, preserve_symlink=true]" "symlink-dirs/text: config unlink wording"
  assert_contains "$TRIO_TXT" "unlink symlinked patmat state directory only (external target directory preserved) [target=$ext_state, preserve_symlink=true]" "symlink-dirs/text: state unlink wording"
  assert_not_contains "$TRIO_TXT" "permanently remove" "symlink-dirs/text: must not say permanently remove"
  assert_not_contains "$TRIO_TXT" "permanently delete" "symlink-dirs/text: must not say permanently delete"
  assert_contains "$TRIO_TXT" "desktop app configs" "symlink-dirs/text: desktop app configs reminder"
  assert_contains "$TRIO_TXT" "external state target directory" "symlink-dirs/text: desktop next_step reminds about external target credentials"
  assert_eq "$fp_sym_home" "$(tree_fingerprint "$h_sym")" "symlink-dirs: zero home writes"
  assert_eq "$fp_ext_cfg" "$(tree_fingerprint "$ext_cfg")" "symlink-dirs: external config target untouched"
  assert_eq "$fp_ext_state" "$(tree_fingerprint "$ext_state")" "symlink-dirs: external state target untouched"

  # 5b. Related dangling symlink inside regular state dir (e.g. broken credentials symlink) -> desktop_app_configs reminder.
  local h_dangling="$TEST_SANDBOX/home-dangling"
  mkdir -p "$h_dangling/.local/state/patmat"
  ln -s "$TEST_SANDBOX/nonexistent-creds-target" "$h_dangling/.local/state/patmat/credentials"
  fp_before=$(tree_fingerprint "$h_dangling")
  run_unbuilt_purge_trio "$checkout" "$no_jq_bin" "$h_dangling" "$h_dangling/.config/patmat" "$h_dangling/.local/state/patmat" \
    || { fail "dangling-cred-link: unbuilt purge trio failed"; return 1; }
  assert_desktop_reminder_json "$TRIO_JQ" "dangling-cred-link/jq"
  assert_desktop_reminder_json "$TRIO_NOJQ" "dangling-cred-link/no-jq"
  assert_contains "$TRIO_TXT" "desktop app configs" "dangling-cred-link/text: desktop app configs reminder"
  assert_eq "$fp_before" "$(tree_fingerprint "$h_dangling")" "dangling-cred-link: zero writes"

  # 5c. Symlinked config_dir ONLY (no state dir) -> B3 symlink wording, NO desktop_app_configs reminder.
  local h_cfg_sym="$TEST_SANDBOX/home-cfg-sym"
  mkdir -p "$h_cfg_sym/.config"
  ln -s "$ext_cfg" "$h_cfg_sym/.config/patmat"
  fp_before=$(tree_fingerprint "$h_cfg_sym")
  run_unbuilt_purge_trio "$checkout" "$no_jq_bin" "$h_cfg_sym" "$h_cfg_sym/.config/patmat" "$h_cfg_sym/.local/state/patmat" \
    || { fail "cfg-sym-only: unbuilt purge trio failed"; return 1; }
  assert_no_desktop_reminder_json "$TRIO_JQ" "cfg-sym-only/jq"
  assert_no_desktop_reminder_json "$TRIO_NOJQ" "cfg-sym-only/no-jq"
  assert_not_contains "$TRIO_TXT" "permanently remove" "cfg-sym-only/text: no permanent delete wording"
  assert_not_contains "$TRIO_TXT" "desktop app configs" "cfg-sym-only/text: no desktop_app_configs reminder"
  assert_eq "$fp_before" "$(tree_fingerprint "$h_cfg_sym")" "cfg-sym-only: zero writes"

  # 5d. Dangling data_state_dir symlink -> non-purge marks cards/pairings unavailable with present=false
  #     (never "no active pairings found"), history present=true; purge emits desktop_app_configs.
  local h_dangling_state="$TEST_SANDBOX/home-dangling-state"
  mkdir -p "$h_dangling_state/.local/state"
  ln -s "$TEST_SANDBOX/missing-state-target" "$h_dangling_state/.local/state/patmat"
  fp_before=$(tree_fingerprint "$h_dangling_state")
  run_unbuilt_purge_trio "$checkout" "$no_jq_bin" "$h_dangling_state" "$h_dangling_state/.config/patmat" "$h_dangling_state/.local/state/patmat" \
    || { fail "dangling-state: unbuilt purge trio failed"; return 1; }
  assert_desktop_reminder_json "$TRIO_JQ" "dangling-state/jq"
  assert_desktop_reminder_json "$TRIO_NOJQ" "dangling-state/no-jq"
  assert_contains "$(jq -r '.data.left_in_place[] | select(.category=="desktop_app_configs") | .next_step' <<<"$TRIO_JQ")" "external state target directory" "dangling-state/jq: external target reminder"
  assert_contains "$TRIO_TXT" "desktop app configs" "dangling-state/text: desktop app configs reminder"
  local ds_np_jq ds_np_nojq ds_np_txt
  rc=0
  ds_np_jq=$(PATH="$(mock_path)" HOME="$h_dangling_state" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$h_dangling_state/.config/patmat" PATMAT_STATE_DIR="$h_dangling_state/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run --json) || rc=$?
  assert_eq "0" "$rc" "dangling-state non-purge jq exits 0"
  rc=0
  ds_np_nojq=$(PATH="$no_jq_bin" HOME="$h_dangling_state" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$h_dangling_state/.config/patmat" PATMAT_STATE_DIR="$h_dangling_state/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run --json) || rc=$?
  assert_eq "0" "$rc" "dangling-state non-purge no-jq exits 0"
  rc=0
  ds_np_txt=$(PATH="$(mock_path)" HOME="$h_dangling_state" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$h_dangling_state/.config/patmat" PATMAT_STATE_DIR="$h_dangling_state/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run) || rc=$?
  assert_eq "0" "$rc" "dangling-state non-purge text exits 0"
  for doc_tag in jq no-jq; do
    if [ "$doc_tag" = "jq" ]; then
      doc_val=$ds_np_jq
    else
      doc_val=$ds_np_nojq
    fi
    assert_eq "false" "$(jq -r '.data.left_in_place[] | select(.category=="long_term_cards") | .present' <<<"$doc_val")" "dangling-state/$doc_tag: cards present=false"
    assert_eq "unavailable" "$(jq -r '.data.left_in_place[] | select(.category=="long_term_cards") | .completeness' <<<"$doc_val")" "dangling-state/$doc_tag: cards completeness=unavailable"
    assert_eq "true" "$(jq -r '.data.left_in_place[] | select(.category=="history_and_logs") | .present' <<<"$doc_val")" "dangling-state/$doc_tag: history present=true"
    assert_eq "false" "$(jq -r '.data.left_in_place[] | select(.category=="active_management_pairings") | .present' <<<"$doc_val")" "dangling-state/$doc_tag: pairings present=false"
    assert_eq "unavailable" "$(jq -r '.data.left_in_place[] | select(.category=="active_management_pairings") | .completeness' <<<"$doc_val")" "dangling-state/$doc_tag: pairings completeness=unavailable"
  done
  assert_not_contains "$ds_np_txt" "no active pairings found" "dangling-state/text: must not say no active pairings found"
  assert_eq "$fp_before" "$(tree_fingerprint "$h_dangling_state")" "dangling-state: zero writes"

  # 5e. Uninspectable non-symlink data_state_dir (regular file + chmod 000 dir) -> conservative
  #     unavailable completeness (present=false) and purge desktop_app_configs reminder.
  local h_nondir="$TEST_SANDBOX/home-nondir-state"
  mkdir -p "$h_nondir/.local/state"
  printf 'not-a-directory\n' >"$h_nondir/.local/state/patmat"
  fp_before=$(tree_fingerprint "$h_nondir")
  run_unbuilt_purge_trio "$checkout" "$no_jq_bin" "$h_nondir" "$h_nondir/.config/patmat" "$h_nondir/.local/state/patmat" \
    || { fail "nondir-state: unbuilt purge trio failed"; return 1; }
  assert_desktop_reminder_json "$TRIO_JQ" "nondir-state/jq"
  assert_desktop_reminder_json "$TRIO_NOJQ" "nondir-state/no-jq"
  assert_contains "$TRIO_TXT" "desktop app configs" "nondir-state/text: desktop app configs reminder"
  local nd_np_jq nd_np_nojq nd_np_txt
  rc=0
  nd_np_jq=$(PATH="$(mock_path)" HOME="$h_nondir" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$h_nondir/.config/patmat" PATMAT_STATE_DIR="$h_nondir/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run --json) || rc=$?
  assert_eq "0" "$rc" "nondir-state non-purge jq exits 0"
  rc=0
  nd_np_nojq=$(PATH="$no_jq_bin" HOME="$h_nondir" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$h_nondir/.config/patmat" PATMAT_STATE_DIR="$h_nondir/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run --json) || rc=$?
  assert_eq "0" "$rc" "nondir-state non-purge no-jq exits 0"
  rc=0
  nd_np_txt=$(PATH="$(mock_path)" HOME="$h_nondir" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
    PATMAT_CONFIG_DIR="$h_nondir/.config/patmat" PATMAT_STATE_DIR="$h_nondir/.local/state/patmat" \
    "$checkout/scripts/patmat" uninstall --dry-run) || rc=$?
  assert_eq "0" "$rc" "nondir-state non-purge text exits 0"
  for doc_tag in jq no-jq; do
    if [ "$doc_tag" = "jq" ]; then
      doc_val=$nd_np_jq
    else
      doc_val=$nd_np_nojq
    fi
    assert_eq "false" "$(jq -r '.data.left_in_place[] | select(.category=="long_term_cards") | .present' <<<"$doc_val")" "nondir-state/$doc_tag: cards present=false"
    assert_eq "unavailable" "$(jq -r '.data.left_in_place[] | select(.category=="long_term_cards") | .completeness' <<<"$doc_val")" "nondir-state/$doc_tag: cards completeness=unavailable"
    assert_eq "true" "$(jq -r '.data.left_in_place[] | select(.category=="history_and_logs") | .present' <<<"$doc_val")" "nondir-state/$doc_tag: history present=true"
    assert_eq "false" "$(jq -r '.data.left_in_place[] | select(.category=="active_management_pairings") | .present' <<<"$doc_val")" "nondir-state/$doc_tag: pairings present=false"
    assert_eq "unavailable" "$(jq -r '.data.left_in_place[] | select(.category=="active_management_pairings") | .completeness' <<<"$doc_val")" "nondir-state/$doc_tag: pairings completeness=unavailable"
  done
  assert_not_contains "$nd_np_txt" "no active pairings found" "nondir-state/text: must not say no active pairings found"
  assert_eq "$fp_before" "$(tree_fingerprint "$h_nondir")" "nondir-state: zero writes"

  # 5f. Regular data_state_dir containing a nested `credentials` symlink -> external dir with
  #     sentinel `.token`: personal:state and desktop_app_configs distinguish local state purge
  #     vs unlinking credentials symlink (external target outside state dir preserved), with
  #     zero writes across jq JSON, no-jq JSON, and plain text.
  local h_nested_cred="$TEST_SANDBOX/home-nested-cred-sym"
  local ext_nested_creds="$TEST_SANDBOX/external-nested-creds"
  mkdir -p "$h_nested_cred/.local/state/patmat" "$ext_nested_creds"
  printf 'external-nested-token\n' >"$ext_nested_creds/claude-desktop.token"
  ln -s "$ext_nested_creds" "$h_nested_cred/.local/state/patmat/credentials"
  local fp_nested_home fp_ext_nested
  fp_nested_home=$(tree_fingerprint "$h_nested_cred")
  fp_ext_nested=$(tree_fingerprint "$ext_nested_creds")
  run_unbuilt_purge_trio "$checkout" "$no_jq_bin" "$h_nested_cred" "$h_nested_cred/.config/patmat" "$h_nested_cred/.local/state/patmat" \
    || { fail "nested-cred-sym: unbuilt purge trio failed"; return 1; }
  local d_sum d_next
  for doc_tag in jq no-jq; do
    if [ "$doc_tag" = "jq" ]; then
      doc_val=$TRIO_JQ
    else
      doc_val=$TRIO_NOJQ
    fi
    assert_desktop_reminder_json "$doc_val" "nested-cred-sym/$doc_tag"
    st_sum=$(jq -r '.data.items[] | select(.id=="personal:state") | .summary' <<<"$doc_val")
    assert_contains "$st_sum" "permanently remove local patmat state directory" "nested-cred-sym/$doc_tag: personal:state purges local state"
    assert_contains "$st_sum" "unlink symlinked credentials entry" "nested-cred-sym/$doc_tag: personal:state unlinks credentials symlink"
    assert_contains "$st_sum" "outside the state directory is preserved" "nested-cred-sym/$doc_tag: personal:state preserves external target"
    assert_not_contains "$st_sum" "and management credentials" "nested-cred-sym/$doc_tag: personal:state must not claim credentials are deleted"

    d_sum=$(jq -r '.data.left_in_place[] | select(.category=="desktop_app_configs") | .summary' <<<"$doc_val")
    assert_contains "$d_sum" "local state directory will be purged" "nested-cred-sym/$doc_tag: desktop summary notes local state purge"
    assert_contains "$d_sum" "credentials symlink is unlinked only" "nested-cred-sym/$doc_tag: desktop summary notes credentials unlink"
    assert_contains "$d_sum" "outside the state directory is preserved" "nested-cred-sym/$doc_tag: desktop summary notes external target preservation"
    assert_not_contains "$d_sum" "pairing credentials (if any) will be purged" "nested-cred-sym/$doc_tag: desktop summary must not claim pairing credentials will be purged"

    d_next=$(jq -r '.data.left_in_place[] | select(.category=="desktop_app_configs") | .next_step' <<<"$doc_val")
    assert_contains "$d_next" "external credentials target directory" "nested-cred-sym/$doc_tag: desktop next_step mentions external credentials target"
    assert_contains "$d_next" "outside the state directory" "nested-cred-sym/$doc_tag: desktop next_step scopes external target"
    assert_contains "$d_next" "patmat-manage" "nested-cred-sym/$doc_tag: desktop next_step mentions patmat-manage"
  done
  assert_contains "$TRIO_TXT" "permanently remove local patmat state directory and unlink symlinked credentials entry (any external credentials target outside the state directory is preserved)" "nested-cred-sym/text: personal:state summary"
  assert_contains "$TRIO_TXT" "local state directory will be purged while the credentials symlink is unlinked only (any external target outside the state directory is preserved" "nested-cred-sym/text: desktop_app_configs summary"
  assert_contains "$TRIO_TXT" "external credentials target directory" "nested-cred-sym/text: desktop_app_configs next_step"
  assert_not_contains "$TRIO_TXT" "pairing credentials (if any) will be purged" "nested-cred-sym/text: must not claim pairing credentials will be purged"
  assert_eq "$fp_nested_home" "$(tree_fingerprint "$h_nested_cred")" "nested-cred-sym: zero home writes"
  assert_eq "$fp_ext_nested" "$(tree_fingerprint "$ext_nested_creds")" "nested-cred-sym: external sentinel untouched"

  if [ "$(id -u)" -ne 0 ]; then
    local h_unreadable="$TEST_SANDBOX/home-unreadable-state"
    mkdir -p "$h_unreadable/.local/state/patmat"
    printf 'hidden-db\n' >"$h_unreadable/.local/state/patmat/state.sqlite3"
    chmod 000 "$h_unreadable/.local/state/patmat"
    local ur_rc=0 ur_np_jq="" ur_np_nojq="" ur_np_txt=""
    run_unbuilt_purge_trio "$checkout" "$no_jq_bin" "$h_unreadable" "$h_unreadable/.config/patmat" "$h_unreadable/.local/state/patmat" || ur_rc=$?
    if [ "$ur_rc" -eq 0 ]; then
      ur_np_jq=$(PATH="$(mock_path)" HOME="$h_unreadable" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
        PATMAT_CONFIG_DIR="$h_unreadable/.config/patmat" PATMAT_STATE_DIR="$h_unreadable/.local/state/patmat" \
        "$checkout/scripts/patmat" uninstall --dry-run --json) || ur_rc=$?
    fi
    if [ "$ur_rc" -eq 0 ]; then
      ur_np_nojq=$(PATH="$no_jq_bin" HOME="$h_unreadable" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
        PATMAT_CONFIG_DIR="$h_unreadable/.config/patmat" PATMAT_STATE_DIR="$h_unreadable/.local/state/patmat" \
        "$checkout/scripts/patmat" uninstall --dry-run --json) || ur_rc=$?
    fi
    if [ "$ur_rc" -eq 0 ]; then
      ur_np_txt=$(PATH="$(mock_path)" HOME="$h_unreadable" PATMAT_BIN="" PATMAT_TEST_MODE=1 \
        PATMAT_CONFIG_DIR="$h_unreadable/.config/patmat" PATMAT_STATE_DIR="$h_unreadable/.local/state/patmat" \
        "$checkout/scripts/patmat" uninstall --dry-run) || ur_rc=$?
    fi
    chmod 700 "$h_unreadable/.local/state/patmat"
    assert_eq "0" "$ur_rc" "chmod-000 state dir previews exit 0"
    assert_desktop_reminder_json "$TRIO_JQ" "chmod-000-state/jq"
    assert_desktop_reminder_json "$TRIO_NOJQ" "chmod-000-state/no-jq"
    assert_contains "$TRIO_TXT" "desktop app configs" "chmod-000-state/text: desktop app configs reminder"
    for doc_tag in jq no-jq; do
      if [ "$doc_tag" = "jq" ]; then
        doc_val=$ur_np_jq
      else
        doc_val=$ur_np_nojq
      fi
      assert_eq "false" "$(jq -r '.data.left_in_place[] | select(.category=="long_term_cards") | .present' <<<"$doc_val")" "chmod-000-state/$doc_tag: cards present=false"
      assert_eq "unavailable" "$(jq -r '.data.left_in_place[] | select(.category=="long_term_cards") | .completeness' <<<"$doc_val")" "chmod-000-state/$doc_tag: cards completeness=unavailable"
      assert_eq "true" "$(jq -r '.data.left_in_place[] | select(.category=="history_and_logs") | .present' <<<"$doc_val")" "chmod-000-state/$doc_tag: history present=true"
      assert_eq "false" "$(jq -r '.data.left_in_place[] | select(.category=="active_management_pairings") | .present' <<<"$doc_val")" "chmod-000-state/$doc_tag: pairings present=false"
      assert_eq "unavailable" "$(jq -r '.data.left_in_place[] | select(.category=="active_management_pairings") | .completeness' <<<"$doc_val")" "chmod-000-state/$doc_tag: pairings completeness=unavailable"
    done
    assert_not_contains "$ur_np_txt" "no active pairings found" "chmod-000-state/text: must not say no active pairings found"
  fi
}

printf 'Running retention, uninstall, and help Bash tests...\n'
run_test "unbuilt_uninstall_preview_left_in_place_and_purge_data" test_unbuilt_uninstall_preview_left_in_place_and_purge_data
run_test "unbuilt_purge_preview_matrix_jq_no_jq_and_text" test_unbuilt_purge_preview_matrix_jq_no_jq_and_text
run_test "shim_subcommand_help_pointer_budget_and_doctor_reference" test_shim_subcommand_help_pointer_budget_and_doctor_reference
printf 'retention & help tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
