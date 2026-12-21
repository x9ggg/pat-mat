#!/usr/bin/env bash
# macOS arm64 standalone release bundle packaging, install.sh prebuilt/source path,
# and sandboxed launchd verification tests (Issue #49 AC1 & AC2; Bash 3.2 compatible).
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

make_sandbox_launchctl() {
  local bin_path="$MOCK_BIN/sandbox-launchctl"
  cat >"$bin_path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
log=${SANDBOX_LAUNCHCTL_LOG:?}
printf '%s\n' "$*" >>"$log"
case "${1:-}" in
  print)
    if [ -f "${SANDBOX_LAUNCHCTL_STATE:-/nonexistent}" ]; then
      printf 'state = waiting\n'
      exit 0
    fi
    exit 113
    ;;
  bootstrap)
    if [ -n "${SANDBOX_LAUNCHCTL_STATE:-}" ]; then
      printf 'loaded\n' >"$SANDBOX_LAUNCHCTL_STATE"
    fi
    exit 0
    ;;
  bootout)
    if [ -n "${SANDBOX_LAUNCHCTL_STATE:-}" ]; then
      rm -f "$SANDBOX_LAUNCHCTL_STATE"
    fi
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
EOF
  chmod 755 "$bin_path"
  printf '%s' "$bin_path"
}

test_package_macos_arm64_bundle_layout_checksum_and_verify() {
  /bin/bash -n "$REPO_ROOT/scripts/package-macos-arm64.sh"
  [ -f "$REPO_ROOT/.github/workflows/release-macos-arm64.yml" ] || fail "missing .github/workflows/release-macos-arm64.yml"

  if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
    printf '  skip macOS arm64 bundle packaging check on %s/%s\n' "$(uname -s)" "$(uname -m)"
    return 0
  fi

  [ -n "${PATMAT_BIN:-}" ] && [ -x "$PATMAT_BIN" ] || fail "PATMAT_BIN must point to built patmat-rs"

  local dist_dir="$TEST_SANDBOX/dist-arm64"
  local rel_ver pkg_json
  rel_ver=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat")
  pkg_json=$("$REPO_ROOT/scripts/package-macos-arm64.sh" \
    --binary "$PATMAT_BIN" \
    --output-dir "$dist_dir" \
    --version "$rel_ver" \
    --git-commit "abc1234" \
    --json)

  jq -e --arg v "$rel_ver" '.ok == true and .data.target == "macos-arm64" and .data.patmat_version == $v and .data.git_commit == "abc1234" and .data.verified == true' <<<"$pkg_json" >/dev/null \
    || fail "unexpected package-macos-arm64 JSON output: $pkg_json"

  local archive="$dist_dir/patmat-${rel_ver}-macos-arm64.tar.gz"
  local sums="$dist_dir/SHA256SUMS"
  [ -f "$archive" ] || fail "missing archive $archive"
  [ -f "$sums" ] || fail "missing SHA256SUMS $sums"

  # Independent SHA-256 verification via shasum -a 256 -c
  (cd "$dist_dir" && shasum -a 256 -c SHA256SUMS >/dev/null) || fail "shasum -a 256 -c SHA256SUMS failed"

  # Inspect tar member list: exact relative paths, zero AppleDouble `._*`, zero `..`/leading `/`
  local entries
  entries=$(tar -tzf "$archive")
  if grep -Eq '(^/|(^|/)\.\.(/|$)|(^|/)\._)' <<<"$entries"; then
    fail "archive contains unsafe path or AppleDouble entry: $entries"
  fi
  for req in bundle-manifest.json scripts/patmat bin/patmat-rs SKILL.md mods/patmat/main.js mods/patmat/mod.json; do
    grep -Fxq "$req" <<<"$entries" || fail "archive missing required member $req"
  done

  # Unpack into temp dir and verify Mach-O arm64, permissions, 6-point check, and bundled launcher
  local unpacked="$TEST_SANDBOX/unpacked"
  mkdir -p "$unpacked"
  tar -xzf "$archive" -C "$unpacked"

  if [ -n "$(find "$unpacked" -type l 2>/dev/null)" ]; then
    fail "unpacked macOS arm64 bundle must contain zero symlinks"
  fi

  local archs
  archs=$(lipo -archs "$unpacked/bin/patmat-rs")
  assert_contains " $archs " " arm64 " "bundled bin/patmat-rs must be Mach-O arm64"

  assert_eq "755" "$(stat -f '%Lp' "$unpacked/scripts/patmat")" "scripts/patmat mode must be 0755"
  assert_eq "755" "$(stat -f '%Lp' "$unpacked/bin/patmat-rs")" "bin/patmat-rs mode must be 0755"
  assert_eq "644" "$(stat -f '%Lp' "$unpacked/bundle-manifest.json")" "bundle-manifest.json mode must be 0644"
  assert_eq "644" "$(stat -f '%Lp' "$unpacked/SKILL.md")" "SKILL.md mode must be 0644"

  local verify_json
  verify_json=$("$unpacked/bin/patmat-rs" install --verify-bundle "$unpacked" \
    --target macos-arm64 --expected-version "$rel_ver" \
    --archive "$archive" --checksums "$sums" --json)
  jq -e '.ok == true and .data.ok == true and (.data.checks | length) == 6 and ([.data.checks[].ok] | all)' <<<"$verify_json" >/dev/null \
    || fail "6-point bundle verification did not report all 6 checks passed: $verify_json"

  # Run unpacked launcher directly with PATMAT_BIN unset -> must dispatch to unpacked bin/patmat-rs
  local ver_out dry_json dp_json
  ver_out=$(PATMAT_BIN="" "$unpacked/scripts/patmat" --version)
  assert_eq "patmat $rel_ver" "$ver_out" "unpacked launcher --version failed"

  local st_dir="$PATMAT_STATE_DIR"
  dry_json=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="$st_dir" PATMAT_INSTALL_STATE_DIR="$st_dir" \
    PATMAT_CONFIG_DIR="$PATMAT_CONFIG_DIR" PATMAT_SERVICE_DIR="$MOCK_HOME/Library/LaunchAgents" \
    PATMAT_SOCKET="$PATMAT_SOCKET" PATMAT_BIN="" \
    "$unpacked/scripts/patmat" install --dry-run --json)
  jq -e '.ok == true and (.data.items[] | select(.id == "binary:patmat-rs") | .kind == "release_bundle")' <<<"$dry_json" >/dev/null \
    || fail "unpacked bundle dry-run should report release_bundle binary item: $dry_json"

  dp_json=$(PATMAT_BIN="" "$unpacked/scripts/patmat" manage desktop-plan \
    --home "$MOCK_HOME" --applications-dir "$TEST_SANDBOX/empty-apps" --json)
  jq -e '.ok == true and (.data.clients | length) == 4' <<<"$dp_json" >/dev/null \
    || fail "unpacked bundle desktop-plan must report all 4 desktop clients: $dp_json"
}

test_install_sh_macos_arm64_prebuilt_launchd_upgrade_and_source_fallback() {
  if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
    printf '  skip macOS arm64 install.sh E2E check on %s/%s\n' "$(uname -s)" "$(uname -m)"
    return 0
  fi

  install_mock_herdr
  make_dummy_bin claude
  cat >"$MOCK_STATE/integration_status" <<'EOF'
claude: current (/mock)
EOF

  local launchctl_bin launchctl_log launchctl_state
  launchctl_bin=$(make_sandbox_launchctl)
  launchctl_log="$TEST_SANDBOX/launchctl.log"
  launchctl_state="$TEST_SANDBOX/launchctl.loaded"

  # 1. Package real local bundle v1 using scripts/package-macos-arm64.sh
  local rel_ver
  rel_ver=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat")
  local dist_v1="$TEST_SANDBOX/dist-v1"
  "$REPO_ROOT/scripts/package-macos-arm64.sh" \
    --binary "$PATMAT_BIN" \
    --output-dir "$dist_v1" \
    --version "$rel_ver" \
    --git-commit "rel-v1" >/dev/null

  # 2. Install via install.sh default prebuilt release flow with PATMAT_BIN="" (no cargo on PATH!)
  local dest="$TEST_SANDBOX/pat-mat-installed"
  local svc_dir="$MOCK_HOME/Library/LaunchAgents"
  local st_dir="$PATMAT_STATE_DIR"
  local out
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" \
    HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" \
    PATMAT_RELEASE_BASE_URL="file://$dist_v1" \
    PATMAT_RELEASE_VERSION="$rel_ver" \
    PATMAT_TEST_MODE=1 \
    PATMAT_STATE_DIR="$st_dir" \
    PATMAT_INSTALL_STATE_DIR="$st_dir" \
    PATMAT_CONFIG_DIR="$PATMAT_CONFIG_DIR" \
    PATMAT_SERVICE_DIR="$svc_dir" \
    PATMAT_SOCKET="$PATMAT_SOCKET" \
    PATMAT_LAUNCHCTL_BIN="$launchctl_bin" \
    SANDBOX_LAUNCHCTL_LOG="$launchctl_log" \
    SANDBOX_LAUNCHCTL_STATE="$launchctl_state" \
    PATMAT_BIN="" \
    "$REPO_ROOT/install.sh" 2>&1)

  assert_contains "$out" "Done."
  assert_contains "$out" "prebuilt release bundle"
  [ -x "$dest/bin/patmat-rs" ] || fail "installed bundle missing bin/patmat-rs"
  [ -L "$MOCK_HOME/.local/bin/patmat" ] || fail "missing ~/.local/bin/patmat symlink"
  assert_eq "rel-v1" "$(jq -r '.git_commit' "$dest/bundle-manifest.json")" "bundle v1 commit mismatch"

  # 3. Verify real macOS launchd LaunchAgent plist + plutil -lint + sandbox launchctl invocations
  local dest_canon plist
  dest_canon=$(cd "$dest" && pwd -P)
  plist="$svc_dir/com.patmat.daemon.plist"
  [ -f "$plist" ] || fail "missing generated LaunchAgent plist $plist"
  /usr/bin/plutil -lint "$plist" >/dev/null || fail "plutil -lint rejected $plist"
  assert_contains "$(cat "$plist")" "<string>com.patmat.daemon</string>"
  assert_contains "$(cat "$plist")" "<string>$dest_canon/bin/patmat-rs</string>"
  assert_contains "$(cat "$plist")" "<string>--login-autostart</string>"
  assert_contains "$(cat "$plist")" "<key>SuccessfulExit</key>"
  assert_not_contains "$(cat "$plist")" "<key>KeepAlive</key>
  <true/>"

  local llog
  llog=$(cat "$launchctl_log")
  assert_contains "$llog" "enable gui/" "install must enable LaunchAgent in sandbox launchctl"
  assert_contains "$llog" "bootstrap gui/" "install must bootstrap LaunchAgent in sandbox launchctl"

  # 4. Run installed launcher with PATMAT_BIN="" -> passive status & doctor --no-start
  local st_json doc_json st_rc=0
  st_json=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="$st_dir" PATMAT_CONFIG_DIR="$PATMAT_CONFIG_DIR" \
    PATMAT_SERVICE_DIR="$svc_dir" PATMAT_SOCKET="$PATMAT_SOCKET" PATMAT_BIN="" \
    "$dest/scripts/patmat" daemon status --json 2>/dev/null) || st_rc=$?
  assert_eq 4 "$st_rc" "stopped daemon status must exit 4 passively without waking daemon"
  jq -e '.data.state == "stopped" and .data.running == false and .data.login_item.manager == "launchd" and .data.login_item.state == "enabled" and .data.login_item.restart_on_failure_only == true' <<<"$st_json" >/dev/null \
    || fail "passive daemon status unexpected: $st_json"

  doc_json=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="$st_dir" PATMAT_CONFIG_DIR="$PATMAT_CONFIG_DIR" \
    PATMAT_SERVICE_DIR="$svc_dir" PATMAT_SOCKET="$PATMAT_SOCKET" PATMAT_BIN="" \
    "$dest/scripts/patmat" doctor --no-start --json)
  jq -e '.ok == true and .data.may_start_daemon == false and .data.may_start_host == false and (.data.checks[] | select(.layer == "daemon" and .component == "daemon") | .code == "daemon_stopped" and .wakes_service == false) and (.data.checks[] | select(.layer == "daemon" and .component == "login_autostart") | .status == "pass")' <<<"$doc_json" >/dev/null \
    || fail "doctor --no-start should remain passive without waking daemon: $doc_json"

  # 5. Disable login autostart via --no-login-autostart -> plist flips RunAtLoad=false + launchctl disable
  : >"$launchctl_log"
  PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="$st_dir" PATMAT_INSTALL_STATE_DIR="$st_dir" \
    PATMAT_CONFIG_DIR="$PATMAT_CONFIG_DIR" PATMAT_SERVICE_DIR="$svc_dir" PATMAT_SOCKET="$PATMAT_SOCKET" \
    PATMAT_LAUNCHCTL_BIN="$launchctl_bin" SANDBOX_LAUNCHCTL_LOG="$launchctl_log" \
    SANDBOX_LAUNCHCTL_STATE="$launchctl_state" PATMAT_BIN="" \
    "$dest/scripts/patmat" install --no-login-autostart >/dev/null
  /usr/bin/plutil -lint "$plist" >/dev/null || fail "plutil -lint rejected disabled $plist"
  assert_contains "$(cat "$plist")" "<key>RunAtLoad</key>
  <false/>"
  assert_contains "$(cat "$launchctl_log")" "disable gui/" "--no-login-autostart must call launchctl disable"

  # 6. Upgrade to bundle v2 while preserving existing config.toml
  printf '[retention]\nmax_age_days = 42\n' >"$PATMAT_CONFIG_DIR/config.toml"
  local dist_v2="$TEST_SANDBOX/dist-v2"
  "$REPO_ROOT/scripts/package-macos-arm64.sh" \
    --binary "$PATMAT_BIN" \
    --output-dir "$dist_v2" \
    --version "$rel_ver" \
    --git-commit "rel-v2" >/dev/null

  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_RELEASE_BASE_URL="file://$dist_v2" PATMAT_RELEASE_VERSION="$rel_ver" \
    PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="$st_dir" PATMAT_INSTALL_STATE_DIR="$st_dir" \
    PATMAT_CONFIG_DIR="$PATMAT_CONFIG_DIR" PATMAT_SERVICE_DIR="$svc_dir" PATMAT_SOCKET="$PATMAT_SOCKET" \
    PATMAT_LAUNCHCTL_BIN="$launchctl_bin" SANDBOX_LAUNCHCTL_LOG="$launchctl_log" \
    SANDBOX_LAUNCHCTL_STATE="$launchctl_state" PATMAT_BIN="" \
    "$REPO_ROOT/install.sh" 2>&1)
  assert_contains "$out" "Done."
  assert_eq "rel-v2" "$(jq -r '.git_commit' "$dest/bundle-manifest.json")" "upgrade must advance bundle-manifest.json to rel-v2"
  assert_contains "$(cat "$PATMAT_CONFIG_DIR/config.toml")" "max_age_days = 42" "upgrade must preserve user config.toml"

  # 6b. Tampered SHA256SUMS MUST fail BEFORE touching existing v2 installation!
  local dist_bad="$TEST_SANDBOX/dist-bad"
  cp -R "$dist_v2" "$dist_bad"
  printf '0000000000000000000000000000000000000000000000000000000000000000  patmat-%s-macos-arm64.tar.gz\n' "$rel_ver" >"$dist_bad/SHA256SUMS"
  local bad_rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_RELEASE_BASE_URL="file://$dist_bad" PATMAT_RELEASE_VERSION="$rel_ver" \
    PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="$st_dir" PATMAT_INSTALL_STATE_DIR="$st_dir" \
    PATMAT_CONFIG_DIR="$PATMAT_CONFIG_DIR" PATMAT_SERVICE_DIR="$svc_dir" PATMAT_SOCKET="$PATMAT_SOCKET" \
    PATMAT_LAUNCHCTL_BIN="$launchctl_bin" SANDBOX_LAUNCHCTL_LOG="$launchctl_log" \
    SANDBOX_LAUNCHCTL_STATE="$launchctl_state" PATMAT_BIN="" \
    "$REPO_ROOT/install.sh" 2>&1) || bad_rc=$?
  assert_eq 1 "$bad_rc" "tampered SHA256SUMS must fail closed"
  assert_contains "$out" "SHA-256 mismatch"
  assert_eq "rel-v2" "$(jq -r '.git_commit' "$dest/bundle-manifest.json")" "failed checksum must leave existing v2 install untouched"

  # 7. --from-source + PATMAT_REF zero-write --dry-run preview remains intact
  local src_dry
  src_dry=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_HOME="$TEST_SANDBOX/src-home" PATMAT_REF="v0.1.0" \
    "$REPO_ROOT/install.sh" --from-source --dry-run --json)
  jq -e '.ok == true and .data.install_method == "source" and .data.pinned_ref == "v0.1.0" and .data.dry_run == true' <<<"$src_dry" >/dev/null \
    || fail "--from-source --dry-run with PATMAT_REF unexpected: $src_dry"
  [ ! -e "$TEST_SANDBOX/src-home" ] || fail "--from-source --dry-run must perform zero writes"
}

echo "Running macOS arm64 release bundle tests..."
run_test "package_macos_arm64_bundle_layout_checksum_and_verify" test_package_macos_arm64_bundle_layout_checksum_and_verify
run_test "install_sh_macos_arm64_prebuilt_launchd_upgrade_and_source_fallback" test_install_sh_macos_arm64_prebuilt_launchd_upgrade_and_source_fallback

printf 'macOS arm64 release tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
