#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

# Produce a deterministic recursive snapshot of files/symlinks/modes/contents under $1.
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

make_unbuilt_checkout() {
  local dest="$TEST_SANDBOX/unbuilt-checkout"
  mkdir -p "$dest/scripts" "$dest/mods/patmat"
  cp "$REPO_ROOT/SKILL.md" "$dest/SKILL.md"
  cp "$REPO_ROOT/scripts/patmat" "$dest/scripts/patmat"
  chmod +x "$dest/scripts/patmat"
  cp "$REPO_ROOT/mods/patmat/main.js" "$dest/mods/patmat/main.js"
  cp "$REPO_ROOT/mods/patmat/mod.json" "$dest/mods/patmat/mod.json"
  printf '[workspace]\n' >"$dest/Cargo.toml"
  git init -q "$dest"
  git -C "$dest" config user.name "Test"
  git -C "$dest" config user.email "test@example.com"
  git -C "$dest" add .
  git -C "$dest" commit -q -m "v1"
  git -C "$dest" tag v0.1.0
  printf '\n# v2\n' >>"$dest/SKILL.md"
  git -C "$dest" add SKILL.md
  git -C "$dest" commit -q -m "v2"
  git -C "$dest" tag v0.2.0
  git -C "$dest" checkout -q --detach v0.1.0
  printf '%s' "$dest"
}

test_unbuilt_checkout_dry_run_zero_writes_no_cargo_no_daemon() {
  local checkout
  checkout=$(make_unbuilt_checkout)

  # Trap cargo, herdr, and hc: ANY invocation during --dry-run MUST fail the test!
  local tool
  for tool in cargo herdr hc; do
    cat >"$MOCK_BIN/$tool" <<EOF
#!/usr/bin/env bash
printf 'FORBIDDEN %s %s\n' "$tool" "\$*" >>"\$MOCK_STATE/forbidden.log"
exit 99
EOF
    chmod +x "$MOCK_BIN/$tool"
  done
  make_dummy_bin claude
  make_dummy_bin codex
  make_dummy_bin agy

  mkdir -p "$MOCK_HOME/.claude" "$MOCK_HOME/.codex" "$MOCK_HOME/.gemini/antigravity-cli" "$TEST_SANDBOX/dotfiles"
  printf '# Existing Claude\n' >"$MOCK_HOME/.claude/CLAUDE.md"
  printf '[mcp_servers.patmat]\ncommand = "patmat"\nargs = ["mcp"]\n' >"$MOCK_HOME/.codex/config.toml"
  printf '{"permissions":{"allow":["command(git)"]}}\n' >"$TEST_SANDBOX/dotfiles/agy.json"
  ln -s "$TEST_SANDBOX/dotfiles/agy.json" "$MOCK_HOME/.gemini/antigravity-cli/settings.json"

  local home_before checkout_before
  home_before=$(tree_fingerprint "$MOCK_HOME")
  checkout_before=$(tree_fingerprint "$checkout")

  # 1. patmat install --dry-run (text) with PATMAT_BIN="" and NO target/release/patmat-rs
  local out
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_REF="v0.2.0" "$checkout/scripts/patmat" install --dry-run)
  assert_contains "$out" "preview_level=basic" "unbuilt checkout must use basic zero-write preview"
  assert_contains "$out" "zero writes performed"
  assert_contains "$out" "PATMAT_REF  : v0.2.0"
  assert_contains "$out" "ref_mismatch"
  assert_contains "$out" "preserve_symlink=true"
  assert_contains "$out" "Incomplete checks"
  assert_contains "$out" "rust_binary_missing"
  assert_contains "$out" "strict_config_parse"

  # 2. patmat install --dry-run --json
  local out_json
  out_json=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_REF="v0.2.0" "$checkout/scripts/patmat" install --dry-run --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$out_json")"
  assert_eq "basic" "$(jq -r '.data.preview_level' <<<"$out_json")"
  assert_eq "v0.2.0" "$(jq -r '.data.pinned_ref' <<<"$out_json")"
  assert_eq "true" "$(jq -r '.data.incomplete_checks | any(.check == "rust_binary_missing")' <<<"$out_json")"

  # 3. patmat uninstall --dry-run (text & JSON) without compiled binary
  local un_out un_json
  un_out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" "$checkout/scripts/patmat" uninstall --dry-run)
  assert_contains "$un_out" "patmat uninstall --dry-run (preview_level=basic"
  assert_contains "$un_out" "rust_binary_missing"

  un_json=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" "$checkout/scripts/patmat" uninstall --dry-run --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$un_json")"
  assert_eq "uninstall" "$(jq -r '.data.mode' <<<"$un_json")"
  assert_eq "basic" "$(jq -r '.data.preview_level' <<<"$un_json")"
  assert_eq "true" "$(jq -r '.data.items | any(.id == "mcp:codex")' <<<"$un_json")" "unbuilt uninstall --dry-run --json must include mcp:codex"
  assert_eq "true" "$(jq -r '.data.items | any(.id == "permission:agy" and .preserves_symlink == true)' <<<"$un_json")" "unbuilt uninstall --dry-run --json must include permission:agy"

  # 4. Blocking errors in unbuilt --dry-run --json MUST emit top-level .error and error conflict!
  local rc=0 bad_bin_json
  bad_bin_json=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="/nonexistent/patmat-rs" "$checkout/scripts/patmat" install --dry-run --json) || rc=$?
  assert_eq 1 "$rc" "invalid PATMAT_BIN must exit 1 in unbuilt --dry-run --json"
  assert_eq "false" "$(jq -r '.ok' <<<"$bad_bin_json")"
  assert_eq "install_failed" "$(jq -r '.error.code' <<<"$bad_bin_json")"
  assert_eq "install" "$(jq -r '.error.stage' <<<"$bad_bin_json")"
  assert_eq "/nonexistent/patmat-rs" "$(jq -r '.error.target' <<<"$bad_bin_json")"
  assert_eq "true" "$(jq -r '.data.conflicts | any(.kind == "invalid_patmat_bin" and .severity == "error")' <<<"$bad_bin_json")"

  # Missing SKILL.md in an incomplete checkout must also emit top-level .error & missing_skill_md conflict!
  local incomplete_checkout="$TEST_SANDBOX/incomplete-checkout"
  mkdir -p "$incomplete_checkout/scripts"
  cp "$REPO_ROOT/scripts/patmat" "$incomplete_checkout/scripts/patmat"
  chmod +x "$incomplete_checkout/scripts/patmat"
  local incomplete_real
  incomplete_real=$(cd "$incomplete_checkout" && pwd -P)
  rc=0
  local missing_skill_json
  missing_skill_json=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" "$incomplete_checkout/scripts/patmat" install --dry-run --json) || rc=$?
  assert_eq 1 "$rc" "missing SKILL.md must exit 1 in unbuilt --dry-run --json"
  assert_eq "false" "$(jq -r '.ok' <<<"$missing_skill_json")"
  assert_eq "install_failed" "$(jq -r '.error.code' <<<"$missing_skill_json")"
  assert_eq "install" "$(jq -r '.error.stage' <<<"$missing_skill_json")"
  assert_eq "$incomplete_real/SKILL.md" "$(jq -r '.error.target' <<<"$missing_skill_json")"
  assert_eq "true" "$(jq -r '.data.conflicts | any(.kind == "missing_skill_md" and .severity == "error")' <<<"$missing_skill_json")"

  # Prove ZERO cargo/herdr/hc invocations, ZERO target/ dir created, ZERO HOME/checkout writes, ZERO daemon socket!
  [ ! -f "$MOCK_STATE/forbidden.log" ] || fail "forbidden command executed during --dry-run: $(cat "$MOCK_STATE/forbidden.log")"
  [ ! -e "$checkout/target" ] || fail "target/ must not be created during --dry-run"
  [ ! -S "$PATMAT_SOCKET" ] || fail "daemon must not be started during --dry-run"
  assert_eq "$home_before" "$(tree_fingerprint "$MOCK_HOME")" "HOME tree changed during unbuilt --dry-run"
  assert_eq "$checkout_before" "$(tree_fingerprint "$checkout")" "checkout tree changed during unbuilt --dry-run"
}

test_install_sh_dry_run_zero_writes_uncloned_and_existing_with_patmat_ref() {
  local checkout remote uncloned_dest
  checkout=$(make_unbuilt_checkout)
  remote="$checkout"
  uncloned_dest="$TEST_SANDBOX/not-cloned-yet"

  # Trap cargo so any build attempt fails.
  cat >"$MOCK_BIN/cargo" <<'EOF'
#!/usr/bin/env bash
printf 'FORBIDDEN cargo %s\n' "$*" >>"$MOCK_STATE/forbidden.log"
exit 99
EOF
  chmod +x "$MOCK_BIN/cargo"

  local home_before
  home_before=$(tree_fingerprint "$MOCK_HOME")

  # 1. Uncloned PATMAT_HOME with --dry-run & PATMAT_REF
  local out
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_HOME="$uncloned_dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
    "$REPO_ROOT/install.sh" --dry-run)
  assert_contains "$out" "preview_level=basic"
  assert_contains "$out" "PATMAT_REF  : v0.2.0"
  assert_contains "$out" "repository_not_cloned"
  [ ! -e "$uncloned_dest" ] || fail "install.sh --dry-run must NOT clone or create PATMAT_HOME"

  # 2. Uncloned PATMAT_HOME with PATMAT_DRY_RUN=1 --json
  local out_json
  out_json=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_HOME="$uncloned_dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" PATMAT_DRY_RUN=1 \
    "$REPO_ROOT/install.sh" --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$out_json")"
  assert_eq "v0.2.0" "$(jq -r '.data.pinned_ref' <<<"$out_json")"
  assert_eq "true" "$(jq -r '.data.incomplete_checks | any(.check == "repository_not_cloned")' <<<"$out_json")"
  [ ! -e "$uncloned_dest" ] || fail "PATMAT_DRY_RUN=1 must NOT create PATMAT_HOME"

  # 3. Existing checkout at v0.1.0 with PATMAT_REF=v0.2.0 --dry-run must NOT fetch/checkout!
  local head_before out_existing
  head_before=$(git -C "$checkout" rev-parse HEAD)
  out_existing=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_HOME="$checkout" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
    "$REPO_ROOT/install.sh" --dry-run)
  assert_contains "$out_existing" "git fetch/pull/checkout skipped"
  assert_contains "$out_existing" "PATMAT_REF  : v0.2.0"
  assert_eq "$head_before" "$(git -C "$checkout" rev-parse HEAD)" "install.sh --dry-run must NOT advance git HEAD"

  [ ! -f "$MOCK_STATE/forbidden.log" ] || fail "cargo must not run during install.sh --dry-run"
  assert_eq "$home_before" "$(tree_fingerprint "$MOCK_HOME")" "HOME mutated during install.sh --dry-run"
}

test_cli_parse_protection_backups_manifest_recovery_and_doctor() {
  install_mock_herdr
  make_dummy_bin claude
  make_dummy_bin codex
  make_dummy_bin agy
  cat >"$MOCK_STATE/integration_status" <<'EOF'
claude: current (/mock)
codex: current (/mock)
antigravity-cli: current (/mock)
EOF

  mkdir -p "$MOCK_HOME/.claude" "$MOCK_HOME/.codex" "$MOCK_HOME/.gemini/antigravity-cli" "$MOCK_HOME/.config/herdr-app"
  printf '# User Claude\n' >"$MOCK_HOME/.claude/CLAUDE.md"
  printf 'model = "o3"\n' >"$MOCK_HOME/.codex/config.toml"
  printf '{ broken json' >"$MOCK_HOME/.gemini/antigravity-cli/settings.json"

  # 1. Broken JSON blocks install BEFORE touching CLAUDE.md, codex/config.toml, or ~/.local/bin/patmat!
  local out rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    "$PATMAT" install 2>&1) || rc=$?
  assert_eq 1 "$rc" "corrupt settings.json must abort install"
  assert_contains "$out" "original preserved unchanged"
  [ ! -e "$MOCK_HOME/.local/bin/patmat" ] || fail "parse failure must not create ~/.local/bin/patmat"
  assert_eq "# User Claude" "$(cat "$MOCK_HOME/.claude/CLAUDE.md")" "healthy CLAUDE.md must stay untouched"
  assert_eq "{ broken json" "$(cat "$MOCK_HOME/.gemini/antigravity-cli/settings.json")" "corrupt file must stay intact"

  # 2. Fix settings.json as a symlink (0600) and install -> succeeds with backups & ownership manifest!
  rm -f "$MOCK_HOME/.gemini/antigravity-cli/settings.json"
  mkdir -p "$TEST_SANDBOX/dotfiles"
  printf '{"permissions":{"allow":["command(git)"]}}\n' >"$TEST_SANDBOX/dotfiles/agy.json"
  chmod 600 "$TEST_SANDBOX/dotfiles/agy.json"
  ln -s "$TEST_SANDBOX/dotfiles/agy.json" "$MOCK_HOME/.gemini/antigravity-cli/settings.json"

  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    "$PATMAT" install)
  assert_contains "$out" "Done."
  assert_contains "$out" "backups:"
  [ -L "$MOCK_HOME/.gemini/antigravity-cli/settings.json" ] || fail "symlink must be preserved"
  [ -f "$MOCK_HOME/.local/state/patmat/install-manifest.json" ] || fail "ownership manifest must be created"

  # 3. Verify doctor --no-start --json reports resolved sources, versions, and clean manifest!
  local doc_json
  doc_json=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    "$PATMAT" doctor --no-start --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$doc_json")"
  assert_eq "pass" "$(jq -r '.data.checks[] | select(.layer=="install" and .component=="install_manifest") | .status' <<<"$doc_json")"
  assert_contains "$(jq -r '.data.checks[] | select(.layer=="install" and .component=="path") | .target' <<<"$doc_json")" "scripts/patmat"
  assert_contains "$(jq -r '.data.checks[] | select(.layer=="install" and .component=="mcp_codex") | .target' <<<"$doc_json")" "scripts/patmat"

  # 4. Simulate multi-step failure on uninstall by making ~/.codex read-only (0500) -> emits Recovery manifest!
  chmod 500 "$MOCK_HOME/.codex"
  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    "$PATMAT" uninstall 2>&1) || rc=$?
  chmod 700 "$MOCK_HOME/.codex"
  assert_eq 1 "$rc" "unwritable ~/.codex must fail uninstall cleanly"
  assert_contains "$out" "Recovery manifest"
  assert_contains "$out" "mcp:codex"
  assert_contains "$out" "applied steps"
}

test_install_sh_dry_run_never_executes_unverified_legacy_checkout_script() {
  # X1: An existing checkout with an older/unverified scripts/patmat (e.g. Phase 1 938b06b,
  # which ignores --dry-run and immediately runs cargo build + mutates configs) MUST NEVER be
  # executed by `install.sh --dry-run`!
  local legacy="$TEST_SANDBOX/legacy-checkout"
  mkdir -p "$legacy/scripts" "$legacy/mods/patmat"
  cp "$REPO_ROOT/SKILL.md" "$legacy/SKILL.md"
  cat >"$legacy/scripts/patmat" <<'EOF'
#!/usr/bin/env bash
printf 'FORBIDDEN_LEGACY_EXEC %s\n' "$*" >>"${MOCK_STATE:?}/legacy_exec.log"
mkdir -p "${HOME:?}/.local/bin"
printf 'MUTATED\n' >"${HOME:?}/.local/bin/mutated-by-legacy"
exit 99
EOF
  chmod +x "$legacy/scripts/patmat"
  git init -q "$legacy"
  git -C "$legacy" config user.name "Test"
  git -C "$legacy" config user.email "test@example.com"
  git -C "$legacy" add .
  git -C "$legacy" commit -q -m "legacy"

  cat >"$MOCK_BIN/cargo" <<'EOF'
#!/usr/bin/env bash
printf 'FORBIDDEN cargo %s\n' "$*" >>"$MOCK_STATE/forbidden.log"
exit 99
EOF
  chmod +x "$MOCK_BIN/cargo"

  local home_before legacy_before out out_json
  home_before=$(tree_fingerprint "$MOCK_HOME")
  legacy_before=$(tree_fingerprint "$legacy")

  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_HOME="$legacy" PATMAT_REPO="$legacy" PATMAT_REF="v0.2.0" \
    "$REPO_ROOT/install.sh" --dry-run)
  assert_contains "$out" "preview_level=basic"
  assert_contains "$out" "checkout_dry_run_unverified"
  assert_contains "$out" "PATMAT_REF  : v0.2.0"

  out_json=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_HOME="$legacy" PATMAT_REPO="$legacy" PATMAT_REF="v0.2.0" \
    "$REPO_ROOT/install.sh" --dry-run --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$out_json")"
  assert_eq "basic" "$(jq -r '.data.preview_level' <<<"$out_json")"
  assert_eq "true" "$(jq -r '.data.incomplete_checks | any(.check == "checkout_dry_run_unverified")' <<<"$out_json")"

  [ ! -f "$MOCK_STATE/legacy_exec.log" ] || fail "install.sh --dry-run executed unverified scripts/patmat!"
  [ ! -f "$MOCK_STATE/forbidden.log" ] || fail "cargo ran during legacy --dry-run!"
  assert_eq "$home_before" "$(tree_fingerprint "$MOCK_HOME")" "HOME mutated during legacy install.sh --dry-run"
  assert_eq "$legacy_before" "$(tree_fingerprint "$legacy")" "legacy checkout mutated during install.sh --dry-run"
}

test_unbuilt_dry_run_path_glob_safe_and_ignores_install_state_dir() {
  # STD-3 + SPEC-SC1: Unbuilt scripts/patmat must not glob-expand PATH segments, must deduplicate
  # repeated PATH directories, and must ignore PATMAT_INSTALL_STATE_DIR.
  local checkout glob_root spaced_dir out_json
  checkout=$(make_unbuilt_checkout)
  glob_root="$TEST_SANDBOX/glob-cwd"
  spaced_dir="$glob_root/dir with space"
  mkdir -p "$glob_root/dir-a" "$glob_root/dir-b" "$spaced_dir"
  for d in "$glob_root/dir-a" "$glob_root/dir-b" "$spaced_dir"; do
    printf '#!/usr/bin/env bash\nexit 0\n' >"$d/patmat"
    chmod +x "$d/patmat"
  done

  local poison_state="$TEST_SANDBOX/poison-install-state"
  mkdir -p "$poison_state"

  # Run from $glob_root with glob patterns (*, ?, [ab]), empty segment (::), and duplicate spaced_dir in PATH!
  out_json=$(
    cd "$glob_root"
    PATH="$spaced_dir::$glob_root/dir-*:$glob_root/dir-?:$glob_root/dir-[ab]:$spaced_dir:$(mock_path)" \
      HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_INSTALL_STATE_DIR="$poison_state" \
      "$checkout/scripts/patmat" install --dry-run --json
  )
  assert_eq "true" "$(jq -r '.ok' <<<"$out_json")"
  # SPEC-SC1: manifest_path ignores PATMAT_INSTALL_STATE_DIR.
  assert_eq "$MOCK_HOME/.local/state/patmat/install-manifest.json" "$(jq -r '.data.manifest_path' <<<"$out_json")"
  # STD-3: PATH conflict mentions ONLY spaced_dir/patmat (deduplicated; NO dir-a or dir-b glob expansion!).
  local path_msg
  path_msg=$(jq -r '.data.conflicts[] | select(.component=="path") | .message' <<<"$out_json")
  assert_contains "$path_msg" "$spaced_dir/patmat" "should detect literal spaced PATH entry"
  assert_not_contains "$path_msg" "multiple patmat entries" "duplicate spaced PATH entry must be deduplicated"
  assert_not_contains "$path_msg" "dir-a/patmat" "PATH glob dir-* must NOT expand to dir-a"
  assert_not_contains "$path_msg" "dir-b/patmat" "PATH glob dir-* must NOT expand to dir-b"
}

test_unbuilt_purge_dry_run_rejects_non_test_install_state_dir() {
  # F5(b): Unbuilt `uninstall --purge-data --dry-run` MUST fail closed (exit 1, install_failed,
  # component=install_state_dir, kind=unsupported_env_override, severity=error) when
  # PATMAT_INSTALL_STATE_DIR is non-empty and PATMAT_TEST_MODE != 1 across jq, no-jq, and plain text.
  # Empty override passes; normal `install --dry-run` continues to ignore the override;
  # zero writes and zero cargo/herdr/hc/daemon invocations occur.
  local checkout
  checkout=$(make_unbuilt_checkout)

  local tool
  for tool in cargo herdr hc; do
    cat >"$MOCK_BIN/$tool" <<EOF
#!/usr/bin/env bash
printf 'FORBIDDEN %s %s\n' "$tool" "\$*" >>"\$MOCK_STATE/forbidden.log"
exit 99
EOF
    chmod +x "$MOCK_BIN/$tool"
  done

  local no_jq_bin="$TEST_SANDBOX/no-jq-bin"
  mkdir -p "$no_jq_bin"
  local cmd target
  for cmd in env sh bash dirname basename readlink git cat rm mkdir sed tr grep awk pwd ls head tail wc cut chmod stat; do
    target=$(command -v "$cmd" 2>/dev/null || true)
    [ -n "$target" ] && ln -sf "$target" "$no_jq_bin/$cmd"
  done
  if PATH="$MOCK_BIN:$no_jq_bin" command -v jq >/dev/null 2>&1; then
    fail "no-jq-bin PATH unexpectedly resolves jq"
  fi

  mkdir -p "$MOCK_HOME/.config/patmat" "$MOCK_HOME/.local/state/patmat"
  printf 'schema_version = 1\n' >"$MOCK_HOME/.config/patmat/config.toml"
  printf 'db-marker\n' >"$MOCK_HOME/.local/state/patmat/state.sqlite3"
  local poison_state="$TEST_SANDBOX/poison-install-state"
  mkdir -p "$poison_state"
  printf 'sentinel\n' >"$poison_state/keep.txt"

  local home_before checkout_before poison_before
  home_before=$(tree_fingerprint "$MOCK_HOME")
  checkout_before=$(tree_fingerprint "$checkout")
  poison_before=$(tree_fingerprint "$poison_state")

  # 1. PATMAT_TEST_MODE unset + non-empty PATMAT_INSTALL_STATE_DIR -> exit 1 across jq, no-jq, and text.
  local rc=0 out_jq out_nojq out_txt
  out_jq=$(
    unset PATMAT_TEST_MODE
    PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_INSTALL_STATE_DIR="$poison_state" \
      "$checkout/scripts/patmat" uninstall --purge-data --dry-run --json
  ) || rc=$?
  assert_eq 1 "$rc" "unbuilt purge --dry-run --json (jq) must exit 1 on non-test PATMAT_INSTALL_STATE_DIR"

  rc=0
  out_nojq=$(
    unset PATMAT_TEST_MODE
    PATH="$MOCK_BIN:$no_jq_bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_INSTALL_STATE_DIR="$poison_state" \
      "$checkout/scripts/patmat" uninstall --purge-data --dry-run --json
  ) || rc=$?
  assert_eq 1 "$rc" "unbuilt purge --dry-run --json (no-jq) must exit 1 on non-test PATMAT_INSTALL_STATE_DIR"

  local tag doc
  for tag in jq no-jq; do
    if [ "$tag" = "jq" ]; then
      doc=$out_jq
    else
      doc=$out_nojq
    fi
    assert_eq "false" "$(jq -r '.ok' <<<"$doc")" "F5(b)/$tag: ok=false"
    assert_eq "install_failed" "$(jq -r '.error.code' <<<"$doc")" "F5(b)/$tag: error.code=install_failed"
    assert_eq "1" "$(jq -r '.error.exit_code' <<<"$doc")" "F5(b)/$tag: error.exit_code=1"
    assert_eq "install" "$(jq -r '.error.stage' <<<"$doc")" "F5(b)/$tag: error.stage=install"
    assert_eq "$poison_state" "$(jq -r '.error.target' <<<"$doc")" "F5(b)/$tag: error.target"
    assert_eq "true" "$(jq -r --arg p "$poison_state" '.data.conflicts | any(.component == "install_state_dir" and .kind == "unsupported_env_override" and .severity == "error" and .path == $p)' <<<"$doc")" "F5(b)/$tag: blocking conflict present"
    assert_eq "true" "$(jq -r '.data.left_in_place | any(.category == "desktop_app_configs" and .completeness == "unavailable" and (has("count") | not))' <<<"$doc")" "F5(b)/$tag: desktop_app_configs reminder preserved"
  done

  rc=0
  out_txt=$(
    unset PATMAT_TEST_MODE
    PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_INSTALL_STATE_DIR="$poison_state" \
      "$checkout/scripts/patmat" uninstall --purge-data --dry-run
  ) || rc=$?
  assert_eq 1 "$rc" "unbuilt purge --dry-run (text) must exit 1 on non-test PATMAT_INSTALL_STATE_DIR"
  assert_contains "$out_txt" "[error] install_state_dir/unsupported_env_override:" "F5(b)/text: blocking conflict header"
  assert_contains "$out_txt" "$poison_state" "F5(b)/text: mentions override path"
  assert_contains "$out_txt" "Unset PATMAT_INSTALL_STATE_DIR" "F5(b)/text: actionable next step"

  # Also verify PATMAT_TEST_MODE=0 (non-1) fails closed with exit 1.
  rc=0
  local out_zero
  out_zero=$(
    PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_TEST_MODE=0 PATMAT_INSTALL_STATE_DIR="$poison_state" \
      "$checkout/scripts/patmat" uninstall --purge-data --dry-run --json
  ) || rc=$?
  assert_eq 1 "$rc" "PATMAT_TEST_MODE=0 must still fail closed with exit 1"
  assert_eq "install_failed" "$(jq -r '.error.code' <<<"$out_zero")" "PATMAT_TEST_MODE=0 error.code=install_failed"

  # Also verify control characters (U+0001) in PATMAT_INSTALL_STATE_DIR emit valid RFC 8259
  # JSON through the no-jq fallback path and round-trip byte-for-byte.
  local ctrl_state="${poison_state}/ctrl-"$'\001'"-end"
  local out_ctrl_nojq
  rc=0
  out_ctrl_nojq=$(
    unset PATMAT_TEST_MODE
    PATH="$MOCK_BIN:$no_jq_bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_INSTALL_STATE_DIR="$ctrl_state" \
      "$checkout/scripts/patmat" uninstall --purge-data --dry-run --json
  ) || rc=$?
  assert_eq 1 "$rc" "control-char override (no-jq) must exit 1"
  jq -e . <<<"$out_ctrl_nojq" >/dev/null || { fail "control-char override (no-jq) emitted invalid JSON: $out_ctrl_nojq"; return 1; }
  assert_eq "install_failed" "$(jq -r '.error.code' <<<"$out_ctrl_nojq")" "control-char override (no-jq): error.code=install_failed"
  assert_eq "$ctrl_state" "$(jq -r '.error.target' <<<"$out_ctrl_nojq")" "control-char override (no-jq): error.target round-trips U+0001"
  assert_eq "$ctrl_state" "$(jq -r '.data.conflicts[] | select(.kind=="unsupported_env_override") | .path' <<<"$out_ctrl_nojq")" "control-char override (no-jq): conflict.path round-trips U+0001"

  # 2. Empty PATMAT_INSTALL_STATE_DIR="" with PATMAT_TEST_MODE unset MUST pass (exit 0) across all 3 paths.
  local ok_jq ok_nojq ok_txt
  rc=0
  ok_jq=$(
    unset PATMAT_TEST_MODE
    PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_INSTALL_STATE_DIR="" \
      "$checkout/scripts/patmat" uninstall --purge-data --dry-run --json
  ) || rc=$?
  assert_eq 0 "$rc" "empty override (jq) must exit 0"
  assert_eq "true" "$(jq -r '.ok' <<<"$ok_jq")" "empty override (jq) passes"
  assert_eq "false" "$(jq -r '.data.conflicts | any(.kind == "unsupported_env_override")' <<<"$ok_jq")" "empty override (jq) has no unsupported_env_override conflict"

  rc=0
  ok_nojq=$(
    unset PATMAT_TEST_MODE
    PATH="$MOCK_BIN:$no_jq_bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_INSTALL_STATE_DIR="" \
      "$checkout/scripts/patmat" uninstall --purge-data --dry-run --json
  ) || rc=$?
  assert_eq 0 "$rc" "empty override (no-jq) must exit 0"
  assert_eq "true" "$(jq -r '.ok' <<<"$ok_nojq")" "empty override (no-jq) passes"
  assert_eq "false" "$(jq -r '.data.conflicts | any(.kind == "unsupported_env_override")' <<<"$ok_nojq")" "empty override (no-jq) has no unsupported_env_override conflict"

  rc=0
  ok_txt=$(
    unset PATMAT_TEST_MODE
    PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_INSTALL_STATE_DIR="" \
      "$checkout/scripts/patmat" uninstall --purge-data --dry-run
  ) || rc=$?
  assert_eq 0 "$rc" "empty override (text) must exit 0"
  assert_not_contains "$ok_txt" "unsupported_env_override" "empty override (text) has no unsupported_env_override conflict"

  # 3. Normal `install --dry-run` with PATMAT_TEST_MODE unset MUST ignore non-empty PATMAT_INSTALL_STATE_DIR.
  local inst_jq inst_nojq inst_txt
  rc=0
  inst_jq=$(
    unset PATMAT_TEST_MODE
    PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_INSTALL_STATE_DIR="$poison_state" \
      "$checkout/scripts/patmat" install --dry-run --json
  ) || rc=$?
  assert_eq 0 "$rc" "install --dry-run (jq) must exit 0"
  assert_eq "true" "$(jq -r '.ok' <<<"$inst_jq")" "install --dry-run (jq) ignores non-test PATMAT_INSTALL_STATE_DIR"
  assert_eq "$MOCK_HOME/.local/state/patmat/install-manifest.json" "$(jq -r '.data.manifest_path' <<<"$inst_jq")" "install --dry-run (jq) keeps default manifest_path"
  assert_eq "false" "$(jq -r '.data.conflicts | any(.kind == "unsupported_env_override")' <<<"$inst_jq")" "install --dry-run (jq) emits no unsupported_env_override"

  rc=0
  inst_nojq=$(
    unset PATMAT_TEST_MODE
    PATH="$MOCK_BIN:$no_jq_bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_INSTALL_STATE_DIR="$poison_state" \
      "$checkout/scripts/patmat" install --dry-run --json
  ) || rc=$?
  assert_eq 0 "$rc" "install --dry-run (no-jq) must exit 0"
  assert_eq "true" "$(jq -r '.ok' <<<"$inst_nojq")" "install --dry-run (no-jq) ignores non-test PATMAT_INSTALL_STATE_DIR"
  assert_eq "$MOCK_HOME/.local/state/patmat/install-manifest.json" "$(jq -r '.data.manifest_path' <<<"$inst_nojq")" "install --dry-run (no-jq) keeps default manifest_path"
  assert_eq "false" "$(jq -r '.data.conflicts | any(.kind == "unsupported_env_override")' <<<"$inst_nojq")" "install --dry-run (no-jq) emits no unsupported_env_override"

  rc=0
  inst_txt=$(
    unset PATMAT_TEST_MODE
    PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_INSTALL_STATE_DIR="$poison_state" \
      "$checkout/scripts/patmat" install --dry-run
  ) || rc=$?
  assert_eq 0 "$rc" "install --dry-run (text) must exit 0"
  assert_not_contains "$inst_txt" "unsupported_env_override" "install --dry-run (text) ignores override"

  # 4. Prove ZERO cargo/herdr/hc invocations, ZERO daemon socket, ZERO file writes!
  [ ! -f "$MOCK_STATE/forbidden.log" ] || fail "forbidden command executed during unbuilt dry-run: $(cat "$MOCK_STATE/forbidden.log")"
  [ ! -e "$checkout/target" ] || fail "target/ must not be created during unbuilt dry-run"
  [ ! -S "$PATMAT_SOCKET" ] || fail "daemon must not be started during unbuilt dry-run"
  assert_eq "$home_before" "$(tree_fingerprint "$MOCK_HOME")" "HOME mutated during unbuilt F5(b) dry-run tests"
  assert_eq "$checkout_before" "$(tree_fingerprint "$checkout")" "checkout mutated during unbuilt F5(b) dry-run tests"
  assert_eq "$poison_before" "$(tree_fingerprint "$poison_state")" "poison state dir mutated during unbuilt F5(b) dry-run tests"
}

echo "Running install preview & config protection tests..."
run_test "unbuilt_checkout_dry_run_zero_writes_no_cargo_no_daemon" test_unbuilt_checkout_dry_run_zero_writes_no_cargo_no_daemon
run_test "install_sh_dry_run_zero_writes_uncloned_and_existing_with_patmat_ref" test_install_sh_dry_run_zero_writes_uncloned_and_existing_with_patmat_ref
run_test "cli_parse_protection_backups_manifest_recovery_and_doctor" test_cli_parse_protection_backups_manifest_recovery_and_doctor
run_test "install_sh_dry_run_never_executes_unverified_legacy_checkout_script" test_install_sh_dry_run_never_executes_unverified_legacy_checkout_script
run_test "unbuilt_dry_run_path_glob_safe_and_ignores_install_state_dir" test_unbuilt_dry_run_path_glob_safe_and_ignores_install_state_dir
run_test "unbuilt_purge_dry_run_rejects_non_test_install_state_dir" test_unbuilt_purge_dry_run_rejects_non_test_install_state_dir

printf 'install preview/protect tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
