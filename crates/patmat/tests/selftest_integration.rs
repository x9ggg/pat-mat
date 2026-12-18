//! Offline deterministic integration tests for `patmat selftest` (Issue #13; rulings Q20, Q25, Q27).
//!
//! Runs the compiled `patmat-rs selftest` binary against an isolated `patmat-rs` daemon and
//! stateful mock `herdr` / `hc` / `codex` executables with ZERO paid model calls and ZERO impact
//! on user sessions or dotfiles.

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

struct SelftestSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
}

impl SelftestSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pmst13-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .unwrap();
        fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let bin_dir = root.path().join("bin");
        let home_dir = root.path().join("home");
        let mock_state = root.path().join("mock-state");
        let state_dir = root.path().join("daemon-state");
        for d in [&bin_dir, &home_dir, &mock_state, &state_dir] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        SelftestSandbox {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            mock_state,
            state_dir,
            socket_path,
        }
    }

    fn patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    fn path_env(&self) -> String {
        let jq_dir = Command::new("which")
            .arg("jq")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| {
                Path::new(s.trim())
                    .parent()
                    .map(|p| p.display().to_string())
            })
            .unwrap_or_else(|| "/opt/homebrew/bin".into());
        format!(
            "{}:{jq_dir}:/usr/bin:/bin:/usr/sbin:/sbin",
            self.bin_dir.display()
        )
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(self.patmat_bin());
        c.args(args);
        c.env_clear();
        c.env("PATH", self.path_env());
        c.env("HOME", &self.home_dir);
        c.env("MOCK_STATE", &self.mock_state);
        c.env("PATMAT_TEST_MODE", "1");
        c.env("PATMAT_STATE_DIR", &self.state_dir);
        c.env("PATMAT_SOCKET", &self.socket_path);
        c
    }

    fn install_mock_codex(&self) {
        write_exec(
            &self.bin_dir.join("codex"),
            "#!/usr/bin/env bash\necho 'codex-cli 0.177.3-mock'\n",
        );
    }

    fn install_mock_client(&self, name: &str, version_line: &str) {
        write_exec(
            &self.bin_dir.join(name),
            &format!("#!/usr/bin/env bash\necho '{version_line}'\n"),
        );
    }

    fn install_mock_herdr(&self) {
        let patmat_bin = self.patmat_bin().to_string_lossy().into_owned();
        let state_dir = self.state_dir.to_string_lossy().into_owned();
        let socket_path = self.socket_path.to_string_lossy().into_owned();
        let script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
mkdir -p "$state/screens" "$state/herdr_sessions"
printf '%s\n' "$*" >>"$state/herdr.log"

# Always preserve a pre-existing user 'default' session so cleanup safety is tested!
if [ ! -f "$state/herdr_sessions/default.json" ]; then
  printf '{{"default":true,"name":"default","running":true,"socket_path":"%s/default.sock"}}\n' "$state/herdr_sessions" >"$state/herdr_sessions/default.json"
  touch "$state/herdr_sessions/default.sock"
fi

if [ "${{1:-}}" = "--version" ]; then
  echo "herdr 0.9.5-mock"
  exit 0
fi

# Handle `herdr --session <name> server`
if [ "${{1:-}}" = "--session" ] && [ "${{3:-}}" = "server" ]; then
  sess=$2
  sock="$state/herdr_sessions/${{sess}}.sock"
  touch "$sock"
  printf '{{"default":false,"name":"%s","running":true,"socket_path":"%s"}}\n' "$sess" "$sock" >"$state/herdr_sessions/${{sess}}.json"
  printf '{{"result":{{"agents":[]}}}}\n' >"$state/agents_${{sess}}.json"
  echo 0 >"$state/pane_seq_${{sess}}"
  # Stay alive briefly until stopped
  sleep 60
  exit 0
fi

# Resolve which session agents file to use from HERDR_SOCKET_PATH
cur_sess="default"
if [ -n "${{HERDR_SOCKET_PATH:-}}" ]; then
  base=$(basename "$HERDR_SOCKET_PATH" .sock)
  cur_sess=$base
fi
agents_file="$state/agents_${{cur_sess}}.json"
[ -f "$agents_file" ] || printf '{{"result":{{"agents":[]}}}}\n' >"$agents_file"

case "${{1:-}}" in
  session)
    sub=${{2:-}}
    case "$sub" in
      list)
        jq -s '{{sessions:.}}' "$state"/herdr_sessions/*.json
        ;;
      stop)
        sess=$3
        if [ -f "$state/herdr_sessions/${{sess}}.json" ]; then
          jq '.running = false' "$state/herdr_sessions/${{sess}}.json" >"$state/herdr_sessions/${{sess}}.tmp"
          mv "$state/herdr_sessions/${{sess}}.tmp" "$state/herdr_sessions/${{sess}}.json"
        fi
        printf 'stopped session %s\n' "$sess"
        ;;
      delete)
        sess=$3
        rm -f "$state/herdr_sessions/${{sess}}.json" "$state/herdr_sessions/${{sess}}.sock"
        printf 'deleted session %s\n' "$sess"
        ;;
    esac
    ;;
  workspace)
    if [ "${{2:-}}" = "create" ]; then
      mode=$(cat "$state/mock_mode" 2>/dev/null || echo ok)
      if [ "$mode" = "host_unavailable" ]; then
        printf '{{"error":{{"code":"host_unavailable","message":"mock herdr workspace create failed"}}}}\n' >&2
        exit 1
      fi
      if [ "$mode" = "host_unsupported" ]; then
        printf '{{}}\n'
        exit 0
      fi
      echo 1 >"$state/pane_seq_${{cur_sess}}"
      printf '{{"result":{{"workspace":{{"workspace_id":"w1"}},"tab":{{"tab_id":"w1:t1"}},"root_pane":{{"pane_id":"w1:p1"}}}}}}\n'
    fi
    ;;
  tab)
    if [ "${{2:-}}" = "create" ]; then
      n=$(cat "$state/pane_seq_${{cur_sess}}" 2>/dev/null || echo 1)
      n=$((n + 1))
      echo "$n" >"$state/pane_seq_${{cur_sess}}"
      printf '{{"result":{{"tab":{{"tab_id":"w1:t%d"}},"root_pane":{{"pane_id":"w1:p%d"}}}}}}\n' "$n" "$n"
    fi
    ;;
  pane)
    sub=${{2:-}}; shift 2
    case "$sub" in
      read)
        pane=$1
        cat "$state/screens/herdr_${{cur_sess}}_${{pane}}.txt" 2>/dev/null || true
        ;;
      get)
        pane=$1
        printf '{{"result":{{"pane":{{"pane_id":"%s","workspace_id":"w1"}}}}}}\n' "$pane"
        ;;
      report-metadata)
        printf '{{"result":{{"ok":true}}}}\n'
        ;;
    esac
    ;;
  agent)
    sub=${{2:-}}; shift 2
    case "$sub" in
      start)
        name=$1; shift
        kind="codex"; pane="w1:p1"
        while [ $# -gt 0 ]; do
          case "$1" in
            --kind) kind=$2; shift 2 ;;
            --pane) pane=$2; shift 2 ;;
            --) break ;;
            *) shift ;;
          esac
        done
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$name" --arg k "$kind" --arg s "sess-${{cur_sess}}-${{pane}}" \
          '.result.agents += [{{"pane_id":$p,"name":$n,"agent":$k,"agent_status":"idle","cwd":"/tmp","state_change_seq":1,"agent_session":{{"value":$s}},"tokens":{{"name":$n}}}}]' \
          "$agents_file" >"$tmp"
        mv "$tmp" "$agents_file"
        : >"$state/screens/herdr_${{cur_sess}}_${{pane}}.txt"
        printf '{{"result":{{"ok":true}}}}\n'
        ;;
      list)
        cat "$agents_file"
        ;;
      get)
        target=$1
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {{result:{{agent:.}}}}' "$agents_file")
        if [ -z "$out" ]; then
          printf '{{"error":{{"code":"not_found","message":"no agent %s"}}}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      read)
        printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
        ;;
      prompt)
        target=$1; text=$2
        mode=$(cat "$state/mock_mode" 2>/dev/null || echo ok)
        # Resolve pane_id if name was given
        pane=$(jq -r --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0].pane_id // $t' "$agents_file")
        if [ "$mode" = "s3_pasted_wrapped_stalled" ] && grep -qE 'Selftest (S3-A|S4-)HOLD' <<<"$text"; then
          ask_id=$(printf '%s\n' "$text" | sed -n 's/^\[pat&mat ask \([^]]*\)\].*/\1/p' | head -1)
          marker=$(printf '%s' "$text" | sed -n 's/.*\(PM1-[A-Za-z0-9_-]*\).*/\1/p')
          printf '%s' "$ask_id" >"$state/s3_held_id"
          printf '› [Pasted Content 312 chars]\n' >>"$state/screens/herdr_${{cur_sess}}_${{pane}}.txt"
          (
            sleep 0.15
            id_a_p1=${{ask_id:0:20}}
            id_a_p2=${{ask_id:20}}
            mk_p1=${{marker:0:24}}
            mk_p2=${{marker:24}}
            printf '│ HOLD_ACK %s\n│ %s %s\n│ %s\n' "$id_a_p1" "$id_a_p2" "$mk_p1" "$mk_p2" \
              >>"$state/screens/herdr_${{cur_sess}}_${{pane}}.txt"
          ) >/dev/null 2>&1 &
          printf '{{"error":{{"code":"agent_prompt_stalled","message":"agent_prompt_stalled on codex herdr"}}}}\n' >&2
          exit 1
        elif [ "$mode" = "s3_missing_receipt" ] && grep -q 'Selftest S3-A HOLD' <<<"$text"; then
          printf '› [Pasted Content 312 chars]\nUnderstood, waiting.\n' >>"$state/screens/herdr_${{cur_sess}}_${{pane}}.txt"
          printf '{{"error":{{"code":"agent_prompt_stalled","message":"agent_prompt_stalled on codex herdr"}}}}\n' >&2
          exit 1
        elif [ "$mode" = "s4_missing_receipt" ] && grep -q 'Selftest S4-HOLD' <<<"$text"; then
          printf '› [Pasted Content 312 chars]\nUnderstood, waiting.\n' >>"$state/screens/herdr_${{cur_sess}}_${{pane}}.txt"
          printf '{{"error":{{"code":"agent_prompt_stalled","message":"agent_prompt_stalled on codex herdr"}}}}\n' >&2
          exit 1
        fi
        printf '%s\n' "$text" >>"$state/screens/herdr_${{cur_sess}}_${{pane}}.txt"

        # If cross_wire mode is enabled and this is a reply to w1:p1, leak it into w1:p2!
        if [ "$mode" = "cross_wire" ] && [ "$pane" = "w1:p1" ] && grep -q '\[pat&mat reply ' <<<"$text"; then
          printf '%s\n' "$text" >>"$state/screens/herdr_${{cur_sess}}_w1:p2.txt"
        fi

        # Resolve checkout-local wrapper on PATH when available, else fallback to compiled patmat-rs.
        pm_cmd=$(command -v patmat 2>/dev/null || printf '%s' "{patmat_bin}")

        # If this is Scenario 1 or Scenario 2 prompt, simulate real client calling `patmat ask`!
        if grep -qE 'Patmat selftest S[12]' <<<"$text"; then
          printf '%s\n' "$text" >>"$state/scenario_prompts.log"
          if [ "$mode" = "runtime_block_auth" ]; then
            printf 'Session expired. Please log in to continue.\n' >>"$state/screens/herdr_${{cur_sess}}_${{pane}}.txt"
            printf '{{"result":{{"ok":true,"agent_status":"idle"}}}}\n'
            exit 0
          elif [ "$mode" = "runtime_block_billing" ]; then
            printf "Claude Code can't use your Claude subscription, usually because a payment is past due\n" >>"$state/screens/herdr_${{cur_sess}}_${{pane}}.txt"
            printf '{{"result":{{"ok":true,"agent_status":"idle"}}}}\n'
            exit 0
          elif [ "$mode" = "runtime_block_quota" ]; then
            printf 'Error: insufficient_quota (HTTP 429 rate_limit_exceeded)\n' >>"$state/screens/herdr_${{cur_sess}}_${{pane}}.txt"
            printf '{{"result":{{"ok":true,"agent_status":"idle"}}}}\n'
            exit 0
          fi
          marker=$(printf '%s' "$text" | sed -n 's/.*\(PM1-[A-Za-z0-9_-]*\).*/\1/p')
          rtok=$(printf '%s' "$text" | sed -n 's/.*\(PM1R-[A-Za-z0-9_-]*\).*/\1/p')
          subj=$(printf '%s' "$text" | sed -n 's/.*subject="\([^"]*\)".*/\1/p')
          ask_target="selftest-r"
          if grep -q 'Patmat selftest S2' <<<"$text"; then
            ask_target="selftest-a"
          fi
          (
            out=$(printf 'Selftest marker %s. Reply with %s' "$marker" "$rtok" \
              | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
                HERDR_ENV=1 HERDR_PANE_ID="$pane" HERDR_SOCKET_PATH="$HERDR_SOCKET_PATH" \
                "$pm_cmd" ask "$ask_target" -s "$subj" 2>&1 || true)
            printf '%s\n' "$out" >>"$state/screens/herdr_${{cur_sess}}_${{pane}}.txt"
          ) >/dev/null 2>&1 &
        fi

        # If this is Event 2 independent re-query prompt, call `patmat result` and print REQUERY_OK!
        if grep -q 'Independent re-query ' <<<"$text" && [ "$mode" != "skip_requery" ] && [ "$mode" != "skip_requery_and_fail_hc_rm" ]; then
          rq_nonce=$(printf '%s' "$text" | sed -n 's/.*Independent re-query \([A-Za-z0-9_-]*\).*/\1/p')
          ask_id=$(printf '%s' "$text" | sed -n 's/.*REQUERY_OK [A-Za-z0-9_-]* \([A-Za-z0-9_-]*\).*/\1/p')
          if [ -n "$rq_nonce" ] && [ -n "$ask_id" ]; then
            (
              res_out=$(PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
                HERDR_ENV=1 HERDR_PANE_ID="$pane" HERDR_SOCKET_PATH="$HERDR_SOCKET_PATH" \
                "$pm_cmd" result "$ask_id" 2>&1 || true)
              tok=$(printf '%s' "$res_out" | sed -n 's/.*\(PM1R-[A-Za-z0-9_-]*\).*/\1/p' | head -1)
              acc=$(printf '%s' "$res_out" | sed -n 's/.*acceptance: \([a-z_]*\).*/\1/p' | head -1)
              printf 'REQUERY_OK %s %s %s %s\n' "$rq_nonce" "$ask_id" "$tok" "$acc" >>"$state/screens/herdr_${{cur_sess}}_${{pane}}.txt"
            ) >/dev/null 2>&1 &
          fi
        fi

        # Stage C explicit S3-A RELEASE / S4 Stage 2 RELEASE prompt: reply to the held ask ID!
        if grep -qE 'Selftest (S3-A RELEASE|S4-RELEASE)' <<<"$text" && [ "$mode" != "receipt_only" ]; then
          rel_id=$(printf '%s' "$text" | sed -n 's/.*ask ID \([A-Za-z0-9_-]*\).*/\1/p')
          rtok=$(printf '%s' "$text" | sed -n 's/.*\(PM1R-[A-Za-z0-9_-]*\).*/\1/p')
          if [ -n "$rel_id" ] && [ -n "$rtok" ]; then
            (
              sleep 0.05
              printf 'Verified answer %s' "$rtok" \
                | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
                  HERDR_ENV=1 HERDR_PANE_ID="$pane" HERDR_SOCKET_PATH="$HERDR_SOCKET_PATH" \
                  "$pm_cmd" reply "$rel_id" >/dev/null 2>&1 || true
            ) >/dev/null 2>&1 &
          fi
        fi

        # If this is a `[pat&mat ask <id>]` message, honor S3-A HOLD / S4-HOLD or simulate replying!
        if grep -q '\[pat&mat ask ' <<<"$text" && [ "$mode" != "receipt_only" ]; then
          ask_id=$(printf '%s\n' "$text" | sed -n 's/^\[pat&mat ask \([^]]*\)\].*/\1/p' | head -1)
          rtok=$(printf '%s' "$text" | sed -n 's/.*\(PM1R-[A-Za-z0-9_-]*\).*/\1/p')
          if grep -q 'Selftest S3-A HOLD' <<<"$text"; then
            printf '%s' "$ask_id" >"$state/s3_held_id"
            if [ "$mode" = "early_s3_a" ] && [ -n "$ask_id" ]; then
              printf 'Premature early answer %s' "$ask_id" \
                | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
                  HERDR_ENV=1 HERDR_PANE_ID="$pane" HERDR_SOCKET_PATH="$HERDR_SOCKET_PATH" \
                  "$pm_cmd" reply "$ask_id" >/dev/null 2>&1 || true
            fi
          elif grep -q 'Selftest S4-HOLD' <<<"$text"; then
            printf '%s' "$ask_id" >"$state/s4_held_id"
            if [ "$mode" = "early_s4" ] && [ -n "$ask_id" ]; then
              printf 'Premature early S4 answer %s' "$ask_id" \
                | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
                  HERDR_ENV=1 HERDR_PANE_ID="$pane" HERDR_SOCKET_PATH="$HERDR_SOCKET_PATH" \
                  "$pm_cmd" reply "$ask_id" >/dev/null 2>&1 || true
            fi
          else
            delay=0.05
            if [ "$mode" = "forward_s3" ] && grep -q 'Selftest S3-B' <<<"$text"; then
              held_id=$(cat "$state/s3_held_id" 2>/dev/null || true)
              if [ -n "$held_id" ]; then
                (
                  sleep 0.02
                  printf 'Out-of-order early answer %s' "$held_id" \
                    | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
                      HERDR_ENV=1 HERDR_PANE_ID="$pane" HERDR_SOCKET_PATH="$HERDR_SOCKET_PATH" \
                      "$pm_cmd" reply "$held_id" >/dev/null 2>&1 || true
                ) >/dev/null 2>&1 &
              fi
              delay=0.35
            elif [ "$mode" = "delayed_b_s3" ] && grep -q 'Selftest S3-B' <<<"$text"; then
              delay=0.35
            elif grep -q 'Selftest S4' <<<"$text"; then
              delay=0.45
            fi
            if [ -f "$state/dirty_repo_target" ]; then
              dirty_file=$(cat "$state/dirty_repo_target")
              printf 'unintended write\n' >"$dirty_file"
            fi
            if [ -n "$ask_id" ] && [ -n "$rtok" ]; then
              (
                sleep "$delay"
                if [ "$mode" = "reply_contains_block_keywords" ]; then
                  reply_body="Verified answer $rtok — normal prose mentioning 请登录 / Please log in / payment is past due / insufficient_quota"
                else
                  reply_body="Verified answer $rtok"
                fi
                printf '%s' "$reply_body" \
                  | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
                    HERDR_ENV=1 HERDR_PANE_ID="$pane" HERDR_SOCKET_PATH="$HERDR_SOCKET_PATH" \
                    "$pm_cmd" reply "$ask_id" >/dev/null 2>&1 || true
              ) >/dev/null 2>&1 &
            fi
          fi
        fi

        printf '{{"result":{{"ok":true,"agent_status":"working"}}}}\n'
        ;;
    esac
    ;;
esac
"#
        );
        write_exec(&self.bin_dir.join("herdr"), &script);
    }

    fn install_mock_hc(&self) {
        let patmat_bin = self.patmat_bin().to_string_lossy().into_owned();
        let state_dir = self.state_dir.to_string_lossy().into_owned();
        let socket_path = self.socket_path.to_string_lossy().into_owned();
        let script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
mkdir -p "$state/screens" "$state/hc_cores"
printf '%s\n' "$*" >>"$state/hc.log"

if [ "${{1:-}}" = "--version" ]; then
  echo "hc 0.1.23-mock"
  exit 0
fi

# Determine isolated core key from HC_SOCKET, HC_TERMINAL_SOCKET, or HC_SESSION
core_key="default"
if [ -n "${{HC_SOCKET:-}}" ]; then
  core_key=$(basename "$HC_SOCKET" .sock)
elif [ -n "${{HC_TERMINAL_SOCKET:-}}" ]; then
  core_key=$(basename "$HC_TERMINAL_SOCKET" .sock)
elif [ -n "${{HC_SESSION:-}}" ]; then
  core_key=$HC_SESSION
fi
terms_file="$state/hc_cores/${{core_key}}_terms.json"
sock_file="${{XDG_RUNTIME_DIR:-$state/hc_cores}}/herdr-core/${{core_key}}.sock"
if [ -n "${{HC_SOCKET:-}}" ]; then
  sock_file=$HC_SOCKET
elif [ -n "${{HC_TERMINAL_SOCKET:-}}" ]; then
  sock_file=$HC_TERMINAL_SOCKET
fi
core_id="core-${{core_key}}"

case "${{1:-}}" in
  server)
    sub=${{2:-}}
    case "$sub" in
      start)
        mkdir -p "$(dirname "$sock_file")"
        touch "$sock_file"
        rm -f "$state/hc_cores/${{core_key}}_pids" "$state/hc_cleanup_phase_armed"
        printf '{{"result":{{"terminals":[]}}}}\n' >"$terms_file"
        echo 0 >"$state/hc_cores/${{core_key}}_seq"
        printf '{{"core":{{"id":"%s","name":"mock"}},"pid":9999,"version":"0.1.23-mock"}}\n' "$core_id"
        ;;
      status)
        if [ -f "$state/hc_cores/${{core_key}}_override_id" ]; then
          core_id=$(cat "$state/hc_cores/${{core_key}}_override_id")
        fi
        st_mode=$(cat "$state/hc_status_mode" 2>/dev/null || echo ok)
        if [ "$st_mode" = "fail" ]; then
          printf '{{"error":{{"kind":"unavailable","message":"mock core status failed"}}}}\n' >&2
          exit 1
        elif [ "$st_mode" = "unknown" ]; then
          printf '{{"core":{{"id":"unknown","name":"mock"}},"pid":9999,"version":"0.1.23-mock"}}\n'
          exit 0
        elif [ "$st_mode" = "replaced" ]; then
          printf '{{"core":{{"id":"core-REPLACED","name":"mock"}},"pid":9999,"version":"0.1.23-mock"}}\n'
          exit 0
        elif [ "$st_mode" = "fail_once_cleanup" ]; then
          if [ -f "$state/hc_cleanup_phase_armed" ]; then
            cnt=$(cat "$state/hc_status_count" 2>/dev/null || echo 0)
            cnt=$((cnt + 1))
            echo "$cnt" >"$state/hc_status_count"
            if [ "$cnt" -eq 1 ]; then
              printf 'cleanup:fail_once\n' >>"$state/hc_status_events.log"
              printf '{{"error":{{"kind":"unavailable","message":"transient status busy"}}}}\n' >&2
              exit 1
            fi
            printf 'cleanup:ok\n' >>"$state/hc_status_events.log"
          else
            printf 'setup:ok\n' >>"$state/hc_status_events.log"
          fi
        fi
        printf '{{"core":{{"id":"%s","name":"mock"}},"pid":9999,"version":"0.1.23-mock"}}\n' "$core_id"
        ;;
      stop)
        printf 'server stop %s\n' "$core_key" >>"$state/hc_cleanup_ops.log"
        if [ -f "$state/hc_cores/${{core_key}}_pids" ]; then
          while IFS= read -r tpid; do
            if [ -n "$tpid" ]; then
              kill -KILL "$tpid" 2>/dev/null || true
              printf '%s\n' "$tpid" >>"$state/hc_reaped_pids.log"
            fi
          done <"$state/hc_cores/${{core_key}}_pids"
          rm -f "$state/hc_cores/${{core_key}}_pids"
        fi
        rm -f "$sock_file" "$terms_file" "$state/hc_cores/${{core_key}}_seq"
        printf '{{"stopped":true}}\n'
        ;;
    esac
    ;;
  run)
    shift
    name="agent"; cwd="/tmp"
    while [ $# -gt 0 ]; do
      case "$1" in
        --name) name=$2; shift 2 ;;
        --cwd) cwd=$2; shift 2 ;;
        --label) shift 2 ;;
        --bg|--json|--no-parent|--no-notify) shift ;;
        --) shift; break ;;
        *) shift ;;
      esac
    done
    n=$(cat "$state/hc_cores/${{core_key}}_seq" 2>/dev/null || echo 0)
    n=$((n + 1))
    echo "$n" >"$state/hc_cores/${{core_key}}_seq"
    addr="t${{n}}"
    sleep 120 </dev/null >/dev/null 2>&1 &
    pid=$!
    printf '%s\n' "$pid" >>"$state/hc_term_pids.log"
    printf '%s\n' "$pid" >>"$state/hc_cores/${{core_key}}_pids"
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg c "$cwd" --argjson p "$pid" \
      '.result.terminals += [{{"address":$a,"name":$n,"state":"live","reported":true,"turn":1,"pid":$p,"created_ms":1700000000000,"cwd":$c,"foreground":{{"name":"codex","pid":$p,"cwd":$c}},"status":{{"app":"codex","state":"idle"}},"labels":{{"patmat.name":$n}}}}]' \
      "$terms_file" >"$tmp"
    mv "$tmp" "$terms_file"
    : >"$state/screens/hc_${{core_key}}_${{addr}}.txt"
    jq -nc --arg a "$addr" --arg c "$cwd" '{{address:$a,agent:"codex",cwd:$c,state:"live",turn:0}}'
    ;;
  wait)
    printf '{{"status":"idle"}}\n'
    ;;
  connect)
    cat >/dev/null
    cat "$terms_file"
    ;;
  get)
    shift
    [ "${{1:-}}" = "--json" ] && shift
    addr=$1
    out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a or .name == $a)][0] // empty' "$terms_file")
    if [ -z "$out" ]; then
      printf '{{"error":{{"kind":"not_found","message":"no terminal %s"}}}}\n' "$addr" >&2
      exit 1
    fi
    get_mode=$(cat "$state/hc_get_mode" 2>/dev/null || echo ok)
    if [ "$get_mode" = "omit_pid" ]; then
      out=$(printf '%s\n' "$out" | jq -c 'del(.pid, .foreground.pid)')
    elif [ "$get_mode" = "omit_pid_once" ]; then
      gcnt_file="$state/hc_cores/${{core_key}}_${{addr}}_get_count"
      gcnt=$(cat "$gcnt_file" 2>/dev/null || echo 0)
      gcnt=$((gcnt + 1))
      echo "$gcnt" >"$gcnt_file"
      if [ "$gcnt" -eq 1 ]; then
        out=$(printf '%s\n' "$out" | jq -c 'del(.pid, .foreground.pid)')
      fi
    elif [ "$get_mode" = "bogus_pid" ]; then
      out=$(printf '%s\n' "$out" | jq -c '.pid = 999999 | .foreground.pid = 999999')
    fi
    printf '%s\n' "$out"
    ;;
  read)
    shift
    while [ $# -gt 1 ]; do shift; done
    addr=$1
    cat "$state/screens/hc_${{core_key}}_${{addr}}.txt" 2>/dev/null || true
    ;;
  kill)
    addr=$2
    if [ -f "$state/snapshot_resources_before_kill" ] && [ ! -f "$state/resources_before_kill.json" ]; then
      tcwd=$(jq -r --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0].cwd // empty' "$terms_file" 2>/dev/null || true)
      if [ -n "$tcwd" ] && [ -f "$(dirname "$tcwd")/resources.json" ]; then
        cp "$(dirname "$tcwd")/resources.json" "$state/resources_before_kill.json" 2>/dev/null || true
      fi
    fi
    printf 'kill %s\n' "$addr" >>"$state/hc_cleanup_ops.log"
    tpid=$(jq -r --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0].pid // empty' "$terms_file" 2>/dev/null || true)
    if [ -n "$tpid" ]; then
      kill -TERM "$tpid" 2>/dev/null || true
      printf '%s\n' "$tpid" >>"$state/hc_reaped_pids.log"
    fi
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .state = "finished" else . end)' "$terms_file" >"$tmp"
    mv "$tmp" "$terms_file"
    ;;
  rm)
    addr=$2
    printf 'rm %s\n' "$addr" >>"$state/hc_cleanup_ops.log"
    mode=$(cat "$state/mock_mode" 2>/dev/null || echo ok)
    if ([ "$mode" = "fail_hc_rm" ] || [ "$mode" = "skip_requery_and_fail_hc_rm" ]) && [ "$addr" = "t1" ]; then
      printf '{{"error":{{"kind":"internal","message":"mock rm denied for %s"}}}}\n' "$addr" >&2
      exit 1
    fi
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(select(.address != $a))' "$terms_file" >"$tmp"
    mv "$tmp" "$terms_file"
    ;;
  send)
    addr=$2; text=$3
    # Scenarios only invoke `hc send` AFTER `setup_three_agents` (including launch PID backfill)
    # completes; arm cleanup-phase fault injection now so transient status tests hit cleanup.
    touch "$state/hc_cleanup_phase_armed"
    mode=$(cat "$state/mock_mode" 2>/dev/null || echo ok)
    printf '%s\n' "$text" >>"$state/screens/hc_${{core_key}}_${{addr}}.txt"

    if [ "$mode" = "cross_wire" ] && [ "$addr" = "t1" ] && grep -q '\[pat&mat reply ' <<<"$text"; then
      printf '%s\n' "$text" >>"$state/screens/hc_${{core_key}}_t2.txt"
    fi

    pm_cmd=$(command -v patmat 2>/dev/null || printf '%s' "{patmat_bin}")

    if grep -qE 'Patmat selftest S[12]' <<<"$text"; then
      marker=$(printf '%s' "$text" | sed -n 's/.*\(PM1-[A-Za-z0-9_-]*\).*/\1/p')
      rtok=$(printf '%s' "$text" | sed -n 's/.*\(PM1R-[A-Za-z0-9_-]*\).*/\1/p')
      subj=$(printf '%s' "$text" | sed -n 's/.*subject="\([^"]*\)".*/\1/p')
      ask_target="selftest-r"
      if grep -q 'Patmat selftest S2' <<<"$text"; then
        ask_target="selftest-a"
      fi
      (
        out=$(printf 'Selftest marker %s. Reply with %s' "$marker" "$rtok" \
          | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
            HC_TERMINAL_ID="$addr" HC_TERMINAL_SOCKET="$sock_file" \
            "$pm_cmd" ask "$ask_target" -s "$subj" 2>&1 || true)
        printf '%s\n' "$out" >>"$state/screens/hc_${{core_key}}_${{addr}}.txt"
      ) >/dev/null 2>&1 &
    fi

    if grep -q 'Independent re-query ' <<<"$text" && [ "$mode" != "skip_requery" ] && [ "$mode" != "skip_requery_and_fail_hc_rm" ]; then
      rq_nonce=$(printf '%s' "$text" | sed -n 's/.*Independent re-query \([A-Za-z0-9_-]*\).*/\1/p')
      ask_id=$(printf '%s' "$text" | sed -n 's/.*REQUERY_OK [A-Za-z0-9_-]* \([A-Za-z0-9_-]*\).*/\1/p')
      if [ -n "$rq_nonce" ] && [ -n "$ask_id" ]; then
        (
          res_out=$(PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
            HC_TERMINAL_ID="$addr" HC_TERMINAL_SOCKET="$sock_file" \
            "$pm_cmd" result "$ask_id" 2>&1 || true)
          tok=$(printf '%s' "$res_out" | sed -n 's/.*\(PM1R-[A-Za-z0-9_-]*\).*/\1/p' | head -1)
          acc=$(printf '%s' "$res_out" | sed -n 's/.*acceptance: \([a-z_]*\).*/\1/p' | head -1)
          printf 'REQUERY_OK %s %s %s %s\n' "$rq_nonce" "$ask_id" "$tok" "$acc" >>"$state/screens/hc_${{core_key}}_${{addr}}.txt"
        ) >/dev/null 2>&1 &
      fi
    fi

    if grep -qE 'Selftest (S3-A RELEASE|S4-RELEASE)' <<<"$text" && [ "$mode" != "receipt_only" ]; then
      rel_id=$(printf '%s' "$text" | sed -n 's/.*ask ID \([A-Za-z0-9_-]*\).*/\1/p')
      rtok=$(printf '%s' "$text" | sed -n 's/.*\(PM1R-[A-Za-z0-9_-]*\).*/\1/p')
      if [ -n "$rel_id" ] && [ -n "$rtok" ]; then
        (
          sleep 0.05
          printf 'Verified answer %s' "$rtok" \
            | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
              HC_TERMINAL_ID="$addr" HC_TERMINAL_SOCKET="$sock_file" \
              "$pm_cmd" reply "$rel_id" >/dev/null 2>&1 || true
        ) >/dev/null 2>&1 &
      fi
    fi

    if grep -q '\[pat&mat ask ' <<<"$text" && [ "$mode" != "receipt_only" ]; then
      ask_id=$(printf '%s\n' "$text" | sed -n 's/^\[pat&mat ask \([^]]*\)\].*/\1/p' | head -1)
      rtok=$(printf '%s' "$text" | sed -n 's/.*\(PM1R-[A-Za-z0-9_-]*\).*/\1/p')
      if grep -q 'Selftest S3-A HOLD' <<<"$text"; then
        printf '%s' "$ask_id" >"$state/s3_held_id"
        if [ "$mode" = "early_s3_a" ] && [ -n "$ask_id" ]; then
          printf 'Premature early answer %s' "$ask_id" \
            | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
              HC_TERMINAL_ID="$addr" HC_TERMINAL_SOCKET="$sock_file" \
              "$pm_cmd" reply "$ask_id" >/dev/null 2>&1 || true
        fi
      elif grep -q 'Selftest S4-HOLD' <<<"$text"; then
        printf '%s' "$ask_id" >"$state/s4_held_id"
        if [ "$mode" = "early_s4" ] && [ -n "$ask_id" ]; then
          printf 'Premature early S4 answer %s' "$ask_id" \
            | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
              HC_TERMINAL_ID="$addr" HC_TERMINAL_SOCKET="$sock_file" \
              "$pm_cmd" reply "$ask_id" >/dev/null 2>&1 || true
        fi
      else
        delay=0.05
        if [ "$mode" = "delayed_b_s3" ] && grep -q 'Selftest S3-B' <<<"$text"; then
          delay=0.35
        elif grep -q 'Selftest S4' <<<"$text"; then
          delay=0.45
        fi
        if [ -n "$ask_id" ] && [ -n "$rtok" ]; then
          (
            sleep "$delay"
            printf 'Verified answer %s' "$rtok" \
              | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
                HC_TERMINAL_ID="$addr" HC_TERMINAL_SOCKET="$sock_file" \
                "$pm_cmd" reply "$ask_id" >/dev/null 2>&1 || true
          ) >/dev/null 2>&1 &
        fi
      fi
    fi

    printf '{{"started":true}}\n'
    ;;
esac
"#
        );
        write_exec(&self.bin_dir.join("hc"), &script);
    }

    fn stop_daemon(&self) {
        for _ in 0..15 {
            let stop_out = self.cmd(&["daemon", "stop"]).output();
            if matches!(stop_out, Ok(ref o) if o.status.success()) {
                return;
            }
            if !self.socket_path.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(40));
        }
    }
    fn reap_mock_hc_pids(&self) {
        let reaped: std::collections::HashSet<i32> =
            fs::read_to_string(self.mock_state.join("hc_reaped_pids.log"))
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.trim().parse::<i32>().ok())
                .collect();
        if let Ok(raw) = fs::read_to_string(self.mock_state.join("hc_term_pids.log")) {
            for line in raw.lines() {
                if let Ok(pid) = line.trim().parse::<i32>() {
                    if pid > 0 && !reaped.contains(&pid) {
                        unsafe {
                            libc::kill(pid, libc::SIGKILL);
                        }
                    }
                }
            }
        }
    }
}

impl Drop for SelftestSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
        self.reap_mock_hc_pids();
    }
}

fn assert_and_clean_retained_hc_workspace(combo: &Value, label: &str) {
    let ws_str = combo["workspace_retained"].as_str().unwrap_or_else(|| {
        panic!("{label}: cleanup with retained resources MUST preserve workspace: {combo}")
    });
    let retained_ws = PathBuf::from(ws_str);
    assert!(
        retained_ws.is_dir(),
        "{label}: retained workspace must exist at {}",
        retained_ws.display()
    );
    let manifest_path = retained_ws.join("resources.json");
    assert!(
        manifest_path.is_file(),
        "{label}: retained workspace must preserve resources.json at {}",
        manifest_path.display()
    );
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let core_ep = manifest["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "hc_core")
        .and_then(|r| r["endpoint"].as_str())
        .unwrap_or_else(|| panic!("{label}: resources.json missing hc_core endpoint: {manifest}"));
    let core_sock = PathBuf::from(core_ep);
    assert!(
        core_sock.exists(),
        "{label}: retained hc_core socket must NOT be unlinked: {}",
        core_sock.display()
    );
    if let Some(short_dir) = core_sock
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
    {
        assert!(
            short_dir.is_dir(),
            "{label}: retained ws.hc_short_dir must exist at {}",
            short_dir.display()
        );
        if short_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("pmst-"))
        {
            let _ = fs::remove_dir_all(short_dir);
        }
    }
    if retained_ws
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("patmat-selftest-"))
    {
        let _ = fs::remove_dir_all(&retained_ws);
    }
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn selftest_cost_gate_blocks_without_yes_or_tty_and_runs_zero_host_calls() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_codex();

    // Missing selectors -> exit 2 (Usage).
    let missing = sb
        .cmd(&["selftest", "--host", "herdr", "--json"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    // Out-of-range timeout -> exit 2 (InvalidArgument).
    let bad_to = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "codex",
            "--timeout",
            "10",
            "--yes",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(bad_to.status.code(), Some(2));

    // Detach from any controlling `/dev/tty` via `setsid()` to verify non-interactive cost gate.
    let mut cmd = sb.cmd(&["selftest", "--host", "herdr", "--client", "codex", "--json"]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "selftest without --yes and without /dev/tty must exit 2 before model launch"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("model usage charges"),
        "must display clear cost notice before exiting; stderr={stderr}"
    );
    assert!(
        !sb.mock_state.join("herdr.log").exists(),
        "cost gate must abort BEFORE invoking any host command"
    );
}

#[test]
fn selftest_reports_dsh_blocked_and_missing_client_skipped_with_zero_host_mutations() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();

    let dsh = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "dsh", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(dsh.status.code(), Some(13));
    let dj: Value = serde_json::from_slice(&dsh.stdout).unwrap();
    assert_eq!(dj["status"], "skip");
    assert_eq!(dj["combinations"][0]["reason_code"], "not_installed");
    assert_eq!(dj["cleanup"]["created"], 0);

    // Client not installed on PATH (`grok`) -> skip with not_installed.
    let miss = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "grok", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(miss.status.code(), Some(13));
    let mj: Value = serde_json::from_slice(&miss.stdout).unwrap();
    assert_eq!(mj["status"], "skip");
    assert_eq!(mj["combinations"][0]["reason_code"], "not_installed");
}

#[test]
fn selftest_passes_all_four_scenarios_on_both_herdr_and_hc_and_cleans_only_own_resources() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.install_mock_codex();

    let out = sb
        .cmd(&[
            "selftest",
            "--host",
            "all",
            "--client",
            "codex",
            "--confirm-paid",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "mock selftest on both hosts must pass; stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "pass");
    assert_eq!(report["cost_confirmed"], true);
    assert!(report["run_id"].as_str().unwrap().starts_with("st_"));
    assert_eq!(report["combinations"].as_array().unwrap().len(), 2);

    for combo in report["combinations"].as_array().unwrap() {
        assert_eq!(combo["status"], "pass", "combo failed: {combo}");
        assert_eq!(combo["client"], "codex");
        assert!(
            combo["client_version"]
                .as_str()
                .unwrap()
                .contains("0.177.3")
        );
        let scs = combo["scenarios"].as_array().unwrap();
        assert_eq!(scs.len(), 4);
        for (idx, sc) in scs.iter().enumerate() {
            assert_eq!(sc["status"], "pass", "scenario failed: {sc}");
            assert!(sc["ask_id"].as_str().is_some());
            assert!(sc["first_reply_location"].as_str().is_some());
            assert!(sc["requery_location"].as_str().is_some());
            if idx < 2 {
                // S1 & S2 require independent client re-query in the exact originating window!
                assert_eq!(sc["first_reply_location"], sc["requery_location"]);
                assert_eq!(
                    sc["observation_source"],
                    "verified_host_screen_client_requery_and_daemon_crosscheck"
                );
            }
            assert_eq!(sc["reply_sha256"].as_str().unwrap().len(), 64);
        }
        // Scenario 3 concurrent reverse order verified!
        assert_eq!(scs[2]["name"], "concurrent_reverse_order");
        assert!(scs[2]["secondary_ask_id"].as_str().is_some());
        assert_eq!(
            scs[2]["reply_order"],
            serde_json::json!(["selftest-b", "selftest-a"])
        );
        // Cleanup removed every created resource and retained none.
        assert!(combo["cleanup"]["created"].as_u64().unwrap() >= 4);
        assert_eq!(combo["cleanup"]["created"], combo["cleanup"]["removed"]);
        assert!(combo["cleanup"]["retained"].as_array().unwrap().is_empty());
        assert!(combo["cleanup"]["errors"].as_array().unwrap().is_empty());
        assert!(combo["workspace_retained"].is_null());
    }

    // Pre-existing user `default` herdr session MUST remain untouched!
    assert!(
        sb.mock_state.join("herdr_sessions/default.json").exists(),
        "selftest cleanup must NEVER delete pre-existing user sessions"
    );

    // Persisted report exists with mode 0600.
    let report_path = PathBuf::from(report["report_path"].as_str().unwrap());
    assert!(report_path.is_file());
    let mode = fs::metadata(&report_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn selftest_rejects_receipt_only_and_cross_wire_and_honors_keep_on_fail() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_codex();

    // 1. Receipt-only mode (host acknowledges delivery, responder never replies) -> MUST FAIL!
    fs::write(sb.mock_state.join("mock_mode"), "receipt_only").unwrap();
    let rec_only = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
        ])
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "8")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        rec_only.status.code(),
        Some(13),
        "receipt_only must exit 13; stdout={} stderr={}",
        String::from_utf8_lossy(&rec_only.stdout),
        String::from_utf8_lossy(&rec_only.stderr)
    );
    let rj: Value = serde_json::from_slice(&rec_only.stdout).unwrap();
    assert_eq!(rj["status"], "fail", "{rj}");
    // Scenario 2 submits an ask and receives a delivery receipt only -> must fail with receipt_only_not_answered!
    assert_eq!(rj["scenarios"][1]["status"], "fail", "{rj}");
    assert_eq!(
        rj["scenarios"][1]["reason_code"], "receipt_only_not_answered",
        "{rj}"
    );
    // Without --keep-on-fail, cleanup still removed created resources.
    assert!(rj["workspace_retained"].is_null());
    assert_eq!(rj["cleanup"]["created"], rj["cleanup"]["removed"]);

    // 2. Cross-wire mode WITH --keep-on-fail -> MUST FAIL with cross_wire_detected AND preserve workspace!
    fs::write(sb.mock_state.join("mock_mode"), "cross_wire").unwrap();
    let xwire = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "codex",
            "--yes",
            "--keep-on-fail",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(xwire.status.code(), Some(13));
    let xj: Value = serde_json::from_slice(&xwire.stdout).unwrap();
    assert_eq!(xj["status"], "fail");
    assert_eq!(xj["scenarios"][0]["reason_code"], "cross_wire_detected");

    let retained_ws = PathBuf::from(xj["workspace_retained"].as_str().unwrap());
    assert!(
        retained_ws.is_dir(),
        "--keep-on-fail must preserve temp workspace {}",
        retained_ws.display()
    );
    assert!(
        retained_ws.join("resources.json").is_file(),
        "--keep-on-fail must preserve resources.json manifest"
    );
    assert!(
        !xj["cleanup"]["retained"].as_array().unwrap().is_empty(),
        "--keep-on-fail must list retained resources"
    );
    // Clean up our retained temp workspace after asserting.
    let _ = fs::remove_dir_all(&retained_ws);
}

/// Ruling #82 §④-B & §④-C regressions:
/// 1. Cold-started Codex on herdr with bare `terminal_id` (no `agent_session`) is listed read-only
///    in `who` and rejected with `identity_unverified` (exit 9, zero prompt deliveries) on `ask`.
/// 2. `/new` (session UUID change on same `terminal_id`) AND `terminal_id` change (same UUID)
///    both reject `reply` to an earlier ask with `stale_instance` (exit 9).
/// 3. Both `ask -> stalled -> unknown -> reply -> result` AND `ask -> reply -> stalled -> unknown -> result`
///    (reply committed BEFORE `herdr agent prompt` returns `agent_prompt_stalled`) preserve the saved
///    reply intact (`delivery="unknown"`, `answer="answered"`, `acceptance="unverified"`, exit 0 on `result`).
#[test]
fn ruling_82_cold_codex_replacement_and_both_stalled_reply_orderings() {
    let sb = SelftestSandbox::new();
    let patmat_bin = sb.patmat_bin().to_string_lossy().into_owned();
    let state_dir = sb.state_dir.to_string_lossy().into_owned();
    let socket_path = sb.socket_path.to_string_lossy().into_owned();

    let herdr_script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
printf '%s\n' "$*" >>"$state/herdr.log"
case "${{1:-}}" in
  session)
    if [ "${{2:-}}" = list ]; then
      printf '{{"sessions":[{{"default":true,"name":"default","running":true,"socket_path":"%s/herdr.sock"}}]}}\n' "$state"
    fi
    ;;
  agent)
    sub=${{2:-}}; shift 2
    case "$sub" in
      list) cat "$state/agents.json" ;;
      get)
        target=$1
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {{result:{{agent:.}}}}' "$state/agents.json")
        [ -n "$out" ] || {{ printf '{{"error":{{"code":"not_found","message":"no agent %s"}}}}\n' "$target" >&2; exit 1; }}
        printf '%s\n' "$out"
        ;;
      read)
        printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
        ;;
      prompt)
        target=$1; text=$2
        mode=$(cat "$state/prompt_mode" 2>/dev/null || echo ok)
        printf '%s\n' "$target" >>"$state/prompt_calls"
        if [ "$mode" = "reply_before_stall" ] && grep -q '\[pat&mat ask ' <<<"$text"; then
          ask_id=$(printf '%s\n' "$text" | sed -n 's/^\[pat&mat ask \([^]]*\)\].*/\1/p' | head -1)
          # Commit reply synchronously BEFORE returning agent_prompt_stalled so Tx C runs AFTER reply!
          rep_pane="$target"
          rep_uuid="uuid-db-1"
          if [ "$target" = "w1:p5" ]; then rep_uuid="uuid-dbb-1"; fi
          printf 'Early reply before stall' \
            | PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="{state_dir}" PATMAT_SOCKET="{socket_path}" \
              HERDR_ENV=1 HERDR_PANE_ID="$rep_pane" HERDR_SOCKET_PATH="$state/herdr.sock" \
              CODEX_THREAD_ID="$rep_uuid" \
              "{patmat_bin}" reply "$ask_id" >/dev/null 2>&1 || true
          printf '{{"error":{{"code":"agent_prompt_stalled","message":"stalled after early reply"}}}}\n' >&2
          exit 1
        elif [ "$mode" = "stalled" ]; then
          printf '{{"error":{{"code":"agent_prompt_stalled","message":"stalled"}}}}\n' >&2
          exit 1
        fi
        printf '{{"result":{{"ok":true,"agent_status":"working"}}}}\n'
        ;;
    esac
    ;;
  pane)
    printf '{{"result":{{"ok":true}}}}\n'
    ;;
esac
"#
    );
    write_exec(&sb.bin_dir.join("herdr"), &herdr_script);
    fs::write(sb.mock_state.join("herdr.sock"), "").unwrap();

    let sock_str = sb
        .mock_state
        .join("herdr.sock")
        .to_string_lossy()
        .into_owned();
    let web_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("HERDR_SOCKET_PATH", sock_str.as_str()),
        ("CODEX_THREAD_ID", "uuid-web-1"),
    ];
    let db_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p2"),
        ("HERDR_SOCKET_PATH", sock_str.as_str()),
        ("CODEX_THREAD_ID", "uuid-db-1"),
    ];

    let dba_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p4"),
        ("HERDR_SOCKET_PATH", sock_str.as_str()),
        ("CODEX_THREAD_ID", "uuid-dba-1"),
    ];
    let _ = db_env;

    // 1. Cold-started Codex (`w1:p3`) with bare `terminal_id` and NO `agent_session`:
    //    listed read-only in `who`, rejected with `identity_unverified` (exit 9, 0 prompt calls) on `ask`.
    fs::write(
        sb.mock_state.join("agents.json"),
        serde_json::json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_1", "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "uuid-web-1"},
                        "tokens": {"name": "web"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "db", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_2", "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "uuid-db-1"},
                        "tokens": {"name": "db"}
                    },
                    {
                        "pane_id": "w1:p3", "name": "cold", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_3", "state_change_seq": 1,
                        "tokens": {"name": "cold"}
                    },
                    {
                        "pane_id": "w1:p4", "name": "db-a", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_4", "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "uuid-dba-1"},
                        "tokens": {"name": "db-a"}
                    },
                    {
                        "pane_id": "w1:p5", "name": "db-b", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_5", "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "uuid-dbb-1"},
                        "tokens": {"name": "db-b"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // `web` resolves cleanly in `idle` state via verified `herdr:codex` session (ruling #82 §①)!
    let who = sb
        .cmd(&["who", "--json"])
        .envs(web_env)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        who.status.success(),
        "idle codex with verified agent_session must resolve"
    );
    let who_arr: Value = serde_json::from_slice(&who.stdout).unwrap();
    assert_eq!(who_arr.as_array().unwrap().len(), 5);

    // Asking `cold` (bare terminal_id, no agent_session) -> exit 9 `identity_unverified`, 0 deliveries!
    let mut cold_cmd = sb.cmd(&["ask", "cold", "--json"]);
    cold_cmd
        .envs(web_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cold_cmd.spawn().unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), b"Hello cold").unwrap();
    drop(child.stdin.take());
    let cold_out = child.wait_with_output().unwrap();
    assert_eq!(cold_out.status.code(), Some(9));
    let cold_j: Value = serde_json::from_slice(&cold_out.stdout).unwrap();
    assert_eq!(cold_j["error"]["code"], "identity_unverified");
    assert!(!sb.mock_state.join("prompt_calls").exists());

    // 2. Ordering A: `ask -> stalled -> unknown -> reply -> result` (isolated target `db-a` so its
    //    Phase 3 #39 `delivery_unknown` pause does not affect Ordering B or Step 4 targets).
    fs::write(sb.mock_state.join("prompt_mode"), "stalled").unwrap();
    let mut a1 = sb.cmd(&["ask", "db-a", "-s", "OrderA", "--json"]);
    a1.envs(web_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut c1 = a1.spawn().unwrap();
    std::io::Write::write_all(c1.stdin.as_mut().unwrap(), b"Check A").unwrap();
    drop(c1.stdin.take());
    let a1_out = c1.wait_with_output().unwrap();
    assert_eq!(a1_out.status.code(), Some(7));
    let id1 = serde_json::from_slice::<Value>(&a1_out.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(sb.mock_state.join("prompt_mode"), "ok").unwrap();
    let mut r1 = sb.cmd(&["reply", &id1, "--json"]);
    r1.envs(dba_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut rc1 = r1.spawn().unwrap();
    std::io::Write::write_all(rc1.stdin.as_mut().unwrap(), b"Answer A").unwrap();
    drop(rc1.stdin.take());
    assert!(rc1.wait_with_output().unwrap().status.success());

    let q1 = sb
        .cmd(&["result", &id1, "--json"])
        .envs(web_env)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(q1.status.code(), Some(0));
    let q1j: Value = serde_json::from_slice(&q1.stdout).unwrap();
    assert_eq!(q1j["data"]["delivery"], "unknown");
    assert_eq!(q1j["data"]["answer"], "answered");
    assert_eq!(q1j["data"]["acceptance"], "unverified");
    assert_eq!(q1j["data"]["reply"]["body"], "Answer A");

    // 3. Ordering B: `ask -> reply -> stalled -> unknown -> result` (Tx C runs AFTER reply committed!)
    fs::write(sb.mock_state.join("prompt_mode"), "reply_before_stall").unwrap();
    let mut a2 = sb.cmd(&["ask", "db-b", "-s", "OrderB", "--json"]);
    a2.envs(web_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut c2 = a2.spawn().unwrap();
    std::io::Write::write_all(c2.stdin.as_mut().unwrap(), b"Check B").unwrap();
    drop(c2.stdin.take());
    let a2_out = c2.wait_with_output().unwrap();
    assert_eq!(a2_out.status.code(), Some(7));
    let id2 = serde_json::from_slice::<Value>(&a2_out.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();

    let q2 = sb
        .cmd(&["result", &id2, "--json"])
        .envs(web_env)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(q2.status.code(), Some(0));
    let q2j: Value = serde_json::from_slice(&q2.stdout).unwrap();
    assert_eq!(q2j["data"]["delivery"], "unknown");
    assert_eq!(q2j["data"]["answer"], "answered");
    assert_eq!(q2j["data"]["acceptance"], "unverified");
    assert_eq!(q2j["data"]["reply"]["body"], "Early reply before stall");

    // 4. `/new` (UUID change on same terminal_id) AND terminal_id change (same UUID) -> both `stale_instance` (exit 9)!
    fs::write(sb.mock_state.join("prompt_mode"), "ok").unwrap();
    let mut a3 = sb.cmd(&["ask", "db", "-s", "Replacement", "--json"]);
    a3.envs(web_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut c3 = a3.spawn().unwrap();
    std::io::Write::write_all(c3.stdin.as_mut().unwrap(), b"Check replacement").unwrap();
    drop(c3.stdin.take());
    let a3_out = c3.wait_with_output().unwrap();
    assert_eq!(a3_out.status.code(), Some(0));
    let id3 = serde_json::from_slice::<Value>(&a3_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Mutate `db` to simulate `/new` (same terminal_id=term_2, new UUID=uuid-db-NEW).
    fs::write(
        sb.mock_state.join("agents.json"),
        serde_json::json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_1", "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "uuid-web-1"},
                        "tokens": {"name": "web"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "db", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_2", "state_change_seq": 2,
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "uuid-db-NEW"},
                        "tokens": {"name": "db"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    let mut r_new = sb.cmd(&["reply", &id3, "--json"]);
    r_new
        .envs([
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p2"),
            ("HERDR_SOCKET_PATH", sock_str.as_str()),
            ("CODEX_THREAD_ID", "uuid-db-NEW"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut rc_new = r_new.spawn().unwrap();
    std::io::Write::write_all(rc_new.stdin.as_mut().unwrap(), b"Stolen after /new").unwrap();
    drop(rc_new.stdin.take());
    let out_new = rc_new.wait_with_output().unwrap();
    assert_eq!(out_new.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&out_new.stdout).unwrap()["error"]["code"],
        "stale_instance"
    );

    // Mutate `db` to simulate terminal change with same original UUID (`term_2` -> `term_99`, UUID `uuid-db-1`).
    fs::write(
        sb.mock_state.join("agents.json"),
        serde_json::json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_1", "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "uuid-web-1"},
                        "tokens": {"name": "web"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "db", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_99", "state_change_seq": 3,
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "uuid-db-1"},
                        "tokens": {"name": "db"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    let mut r_term = sb.cmd(&["reply", &id3, "--json"]);
    r_term
        .envs(db_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut rc_term = r_term.spawn().unwrap();
    std::io::Write::write_all(
        rc_term.stdin.as_mut().unwrap(),
        b"Stolen after terminal change",
    )
    .unwrap();
    drop(rc_term.stdin.take());
    let out_term = rc_term.wait_with_output().unwrap();
    assert_eq!(out_term.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&out_term.stdout).unwrap()["error"]["code"],
        "stale_instance"
    );
}

/// Issue #14 & Ruling #106 offline regressions:
/// 1. `agy` (`transport=patmat_cli`, `mcp_status=unverified_dotfile_freeze`), `claude`
///    (`transport=patmat_mcp`), and `grok` (`transport=patmat_mcp`) each pass all 4 scenarios
///    across both mock hosts using `--workspace-root` (`workspace_strategy=trusted_subdirectory`).
/// 2. Missing independent Event-2 client re-query (`skip_requery`) reports `unverified`
///    (`client_requery_unobserved`, exit 13) rather than falsely passing on daemon cross-check alone.
/// 3. Failing `hc rm` during cleanup does NOT increment `removed`, populates `cleanup.errors` and
///    `cleanup.retained`, and flips overall status to `fail` (`cleanup_failed`, exit 13).
#[test]
fn issue_14_other_clis_transport_workspace_root_requery_and_cleanup_regressions() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.install_mock_client("agy", "1.5.30-mock");
    sb.install_mock_client("claude", "2.1.339-mock (Claude Code)");
    sb.install_mock_client("grok", "grok 1.0.112-mock");

    let trusted_root = TempDir::new().unwrap();
    let root_str = trusted_root.path().to_string_lossy().into_owned();

    // 1. Verify agy (patmat_cli), claude (patmat_mcp), and grok (patmat_mcp) across both hosts!
    for (cli, exp_transport, exp_mcp) in [
        ("agy", "patmat_cli", "unverified_dotfile_freeze"),
        ("claude", "patmat_mcp", "isolated_mcp_configured"),
        ("grok", "patmat_mcp", "isolated_mcp_configured"),
    ] {
        let out = sb
            .cmd(&[
                "selftest",
                "--host",
                "all",
                "--client",
                cli,
                "--workspace-root",
                &root_str,
                "--yes",
                "--json",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "mock selftest for {cli} must pass; stdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(rep["status"], "pass");
        for combo in rep["combinations"].as_array().unwrap() {
            assert_eq!(combo["client"], cli);
            assert_eq!(combo["transport"], exp_transport);
            assert_eq!(combo["mcp_status"], exp_mcp);
            assert_eq!(combo["workspace_strategy"], "trusted_subdirectory");
            assert_eq!(combo["status"], "pass");
            assert_eq!(combo["cleanup"]["created"], combo["cleanup"]["removed"]);
            assert!(combo["cleanup"]["errors"].as_array().unwrap().is_empty());
        }
    }

    // 2. Missing Event 2 client re-query MUST return `unverified` (`client_requery_unobserved`, exit 13)!
    fs::write(sb.mock_state.join("mock_mode"), "skip_requery").unwrap();
    let unv = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "agy", "--yes", "--json",
        ])
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "12")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        unv.status.code(),
        Some(13),
        "skip_requery must exit 13; stdout={} stderr={}",
        String::from_utf8_lossy(&unv.stdout),
        String::from_utf8_lossy(&unv.stderr)
    );
    let uj: Value = serde_json::from_slice(&unv.stdout).unwrap();
    assert_eq!(uj["status"], "unverified", "{uj}");
    assert_eq!(uj["scenarios"][0]["status"], "unverified", "{uj}");
    assert_eq!(
        uj["scenarios"][0]["reason_code"], "client_requery_unobserved",
        "{uj}"
    );
    assert!(
        uj["scenarios"][0]["first_reply_location"].is_string(),
        "{uj}"
    );
    assert!(uj["scenarios"][0]["requery_location"].is_null(), "{uj}");

    // 3. `hc rm` cleanup error MUST NOT inflate `removed` and MUST fail with `cleanup_failed` (exit 13)!
    fs::write(sb.mock_state.join("mock_mode"), "fail_hc_rm").unwrap();
    let cln = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "claude", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(cln.status.code(), Some(13));
    let cj: Value = serde_json::from_slice(&cln.stdout).unwrap();
    assert_eq!(cj["status"], "fail");
    assert_eq!(cj["combinations"][0]["reason_code"], "cleanup_failed");
    assert!(
        cj["cleanup"]["removed"].as_u64().unwrap() < cj["cleanup"]["created"].as_u64().unwrap()
    );
    assert!(!cj["cleanup"]["errors"].as_array().unwrap().is_empty());
    assert!(!cj["cleanup"]["retained"].as_array().unwrap().is_empty());
    assert_and_clean_retained_hc_workspace(&cj["combinations"][0], "fail_hc_rm");
}

/// Regression tests for MF-21 (existing-auth gate + `--workspace-root` repo diff check) and
/// MF-22 (S3 forward reply order MUST fail + cleanup failure flips `unverified` -> `fail`):
#[test]
fn mf21_existing_auth_gate_repo_diff_and_mf22_forward_s3_and_unverified_cleanup_fail() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.install_mock_client("codex", "codex-cli 0.177.3-mock");
    sb.install_mock_client("claude", "2.1.339-mock (Claude Code)");

    // 1. MF-21 / ruling #147: In production mode (`PATMAT_TEST_MODE` unset) in non-TTY,
    //    `--yes` ALONE (even with `--workspace-root`) MUST exit 2 with exact JSON error on stdout
    //    and ZERO daemon/host/workspace side effects!
    let prod_home = TempDir::new().unwrap();
    let trusted_dir = prod_home.path().join("trusted");
    fs::create_dir_all(&trusted_dir).unwrap();
    for extra in [
        vec![],
        vec!["--workspace-root", trusted_dir.to_str().unwrap()],
    ] {
        let mut args = vec![
            "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
        ];
        args.extend(extra);
        let mut cmd = Command::new(sb.patmat_bin());
        cmd.args(&args)
            .env_clear()
            .env("PATH", sb.path_env())
            .env("HOME", prod_home.path())
            .env("MOCK_STATE", &sb.mock_state)
            .stdin(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "MF-21: --yes without --allow-existing-auth in non-TTY prod mode MUST exit 2; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["error"]["code"], "usage");
        assert_eq!(doc["error"]["stage"], "selftest");
        assert!(
            doc["error"]["message"]
                .as_str()
                .unwrap()
                .contains("--allow-existing-auth")
        );
        assert!(
            doc["error"]["next_step"]
                .as_str()
                .unwrap()
                .contains("--allow-existing-auth")
        );
        assert!(
            !sb.mock_state.join("herdr.log").exists(),
            "existing-auth gate must reject BEFORE any host command"
        );
        assert!(
            fs::read_dir(&trusted_dir).unwrap().next().is_none(),
            "existing-auth gate must reject BEFORE creating workspace"
        );
    }

    // 2. MF-22: Scenario 3 (`concurrent_reverse_order`) MUST FAIL with `reply_order_not_reversed`
    //    when replies arrive in forward order (`A` before `B`)!
    fs::write(sb.mock_state.join("mock_mode"), "forward_s3").unwrap();
    let fwd = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        fwd.status.code(),
        Some(13),
        "MF-22: forward S3 order MUST fail (exit 13); stdout={}",
        String::from_utf8_lossy(&fwd.stdout)
    );
    let fj: Value = serde_json::from_slice(&fwd.stdout).unwrap();
    assert_eq!(fj["status"], "fail");
    let s3 = fj["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "concurrent_reverse_order")
        .unwrap();
    assert_eq!(s3["status"], "fail");
    assert_eq!(s3["reason_code"], "reply_order_not_reversed");
    assert_eq!(
        s3["reply_order"],
        serde_json::json!(["selftest-a", "selftest-b"])
    );

    // 3. MF-22: When a run finishes `unverified` (`skip_requery`) AND teardown hits `hc rm` error,
    //    `run_combination` MUST flip `unverified` -> `fail` (`cleanup_failed`, exit 13)!
    fs::write(
        sb.mock_state.join("mock_mode"),
        "skip_requery_and_fail_hc_rm",
    )
    .unwrap();
    let unv_cln = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "claude", "--yes", "--json",
        ])
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "12")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        unv_cln.status.code(),
        Some(13),
        "skip_requery_and_fail_hc_rm must exit 13; stdout={} stderr={}",
        String::from_utf8_lossy(&unv_cln.stdout),
        String::from_utf8_lossy(&unv_cln.stderr)
    );
    let ucj: Value = serde_json::from_slice(&unv_cln.stdout).unwrap();
    assert_eq!(
        ucj["status"], "fail",
        "MF-22: cleanup error on unverified run MUST flip status to fail: {ucj}"
    );
    assert_eq!(
        ucj["combinations"][0]["reason_code"], "cleanup_failed",
        "MF-22: cleanup error on unverified run MUST report cleanup_failed: {ucj}"
    );
    assert!(
        !ucj["cleanup"]["errors"].as_array().unwrap().is_empty(),
        "MF-22: expected non-empty cleanup.errors: {ucj}"
    );
    assert_and_clean_retained_hc_workspace(&ucj["combinations"][0], "skip_requery_and_fail_hc_rm");

    // 4. MF-21: `--workspace-root` inside a git repository MUST detect unexpected repo changes
    //    outside the run workspace, fail with `repo_modified`, and NEVER auto-clean the file!
    fs::write(sb.mock_state.join("mock_mode"), "ok").unwrap();
    let repo_dir = TempDir::new().unwrap();
    let init = Command::new("git")
        .args(["init", "-q", repo_dir.path().to_str().unwrap()])
        .status()
        .unwrap();
    assert!(init.success());
    let ws_root = repo_dir.path().join("target_ws");
    fs::create_dir_all(&ws_root).unwrap();
    fs::write(repo_dir.path().join(".gitignore"), "target_ws/\n").unwrap();
    let _ = Command::new("git")
        .args([
            "-C",
            repo_dir.path().to_str().unwrap(),
            "config",
            "user.name",
            "Test",
        ])
        .status();
    let _ = Command::new("git")
        .args([
            "-C",
            repo_dir.path().to_str().unwrap(),
            "config",
            "user.email",
            "t@example.com",
        ])
        .status();
    let _ = Command::new("git")
        .args(["-C", repo_dir.path().to_str().unwrap(), "add", ".gitignore"])
        .status();
    let _ = Command::new("git")
        .args([
            "-C",
            repo_dir.path().to_str().unwrap(),
            "commit",
            "-q",
            "-m",
            "init",
        ])
        .status();

    let stray_file = repo_dir.path().join("unexpected-write.txt");
    fs::write(
        sb.mock_state.join("dirty_repo_target"),
        stray_file.to_string_lossy().as_bytes(),
    )
    .unwrap();

    let dirty = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "codex",
            "--workspace-root",
            ws_root.to_str().unwrap(),
            "--yes",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        dirty.status.code(),
        Some(13),
        "MF-21: unexpected repo change under --workspace-root MUST fail (exit 13): stdout={}",
        String::from_utf8_lossy(&dirty.stdout)
    );
    let dj: Value = serde_json::from_slice(&dirty.stdout).unwrap();
    assert_eq!(dj["status"], "fail");
    assert_eq!(dj["combinations"][0]["reason_code"], "repo_modified");
    assert!(
        stray_file.exists(),
        "MF-21: selftest MUST NOT auto-reset or git-clean unexpected repo changes"
    );
}

/// Ruling #147 (`ruling_seq146.md:40,42,129-133`) offline integration matrix:
/// 1. Inherited `agy` settings widening (`~/.gemini/antigravity-cli/settings.json` and ancestor
///    workspace `.gemini/settings.json`) fails closed as `unverified` (`reason_code: "blocked"`,
///    exit 13) with ZERO host calls or `agy` launches.
/// 2. `--allow-existing-auth` without `--yes`/`--confirm-paid` exits 2 (cannot bypass paid gate).
/// 3. All 4 live existing-auth clients (`codex`, `agy`, `claude`, `grok`) and `all` with `--yes`
///    or `--confirm-paid` alone exit 2 in non-TTY prod mode with exact Ruling #147 JSON error.
/// 4. Piped stdin `"y\ny\n"` NEVER bypasses `/dev/tty` for paid or existing-auth confirmation.
#[test]
fn mf21_ruling_147_agy_inherited_config_blocked_and_auth_matrix_offline() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_client("agy", "1.5.30-mock");
    sb.install_mock_client("codex", "codex-cli 0.177.3-mock");
    sb.install_mock_client("claude", "2.1.339-mock (Claude Code)");
    sb.install_mock_client("grok", "grok 1.0.112-mock");

    // 1a. Inherited `$HOME/.gemini/antigravity-cli/settings.json` widening -> `blocked` (exit 13),
    //     zero host calls and zero workspace creation.
    fs::create_dir_all(sb.home_dir.join(".gemini/antigravity-cli")).unwrap();
    fs::write(
        sb.home_dir.join(".gemini/antigravity-cli/settings.json"),
        r#"{"toolPermission":"always-proceed","permissions":{"allow":["command(bash)"]}}"#,
    )
    .unwrap();
    let blocked_home = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "agy", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        blocked_home.status.code(),
        Some(13),
        "MF-21: inherited agy config widening MUST fail closed (exit 13); stdout={} stderr={}",
        String::from_utf8_lossy(&blocked_home.stdout),
        String::from_utf8_lossy(&blocked_home.stderr)
    );
    let bhj: Value = serde_json::from_slice(&blocked_home.stdout).unwrap();
    assert_eq!(bhj["status"], "unverified");
    assert_eq!(bhj["combinations"][0]["reason_code"], "blocked");
    assert_eq!(bhj["cleanup"]["created"], 0);
    let herdr_log_home = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    assert!(
        !herdr_log_home.contains("session new")
            && !herdr_log_home.contains("workspace create")
            && !herdr_log_home.contains("agent start"),
        "blocked agy preflight MUST abort BEFORE any host session/agent mutation; herdr.log={herdr_log_home}"
    );

    // 1b. Clean HOME, but parent workspace `.gemini/settings.json` widens `allowNonWorkspaceAccess` -> `blocked`.
    fs::write(
        sb.home_dir.join(".gemini/antigravity-cli/settings.json"),
        r#"{"agentMode":"","toolPermission":"request-review","allowNonWorkspaceAccess":false}"#,
    )
    .unwrap();
    let parent_ws = TempDir::new().unwrap();
    let child_ws = parent_ws.path().join("nested/ws_root");
    fs::create_dir_all(&child_ws).unwrap();
    fs::create_dir_all(parent_ws.path().join(".gemini")).unwrap();
    fs::write(
        parent_ws.path().join(".gemini/settings.json"),
        r#"{"allowNonWorkspaceAccess":true}"#,
    )
    .unwrap();
    let blocked_ws = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "agy",
            "--workspace-root",
            child_ws.to_str().unwrap(),
            "--yes",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(blocked_ws.status.code(), Some(13));
    let bwj: Value = serde_json::from_slice(&blocked_ws.stdout).unwrap();
    assert_eq!(bwj["status"], "unverified");
    assert_eq!(bwj["combinations"][0]["reason_code"], "blocked");
    assert_eq!(bwj["cleanup"]["created"], 0);
    let herdr_log_ws = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    assert!(
        !herdr_log_ws.contains("session new")
            && !herdr_log_ws.contains("workspace create")
            && !herdr_log_ws.contains("agent start"),
        "blocked workspace-ancestor agy preflight MUST abort BEFORE any host session/agent mutation; herdr.log={herdr_log_ws}"
    );
    // Clear `herdr.log` before auth-gate checks so we assert ZERO host commands (not even `--version`).
    let _ = fs::remove_file(sb.mock_state.join("herdr.log"));

    // Helper for detached (`setsid`) production-mode subprocess invocations (zero controlling TTY).
    let prod_home = TempDir::new().unwrap();
    let run_detached_prod = |args: &[&str], stdin_bytes: Option<&[u8]>| -> std::process::Output {
        let mut cmd = Command::new(sb.patmat_bin());
        cmd.args(args)
            .env_clear()
            .env("PATH", sb.path_env())
            .env("HOME", prod_home.path())
            .env("MOCK_STATE", &sb.mock_state)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_bytes.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut child = cmd.spawn().unwrap();
        if let Some(bytes) = stdin_bytes {
            use std::io::Write;
            let _ = child.stdin.as_mut().unwrap().write_all(bytes);
            drop(child.stdin.take());
        }
        child.wait_with_output().unwrap()
    };

    // 2. `--allow-existing-auth` WITHOUT `--yes` / `--confirm-paid` MUST still exit 2!
    let no_yes = run_detached_prod(
        &[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "codex",
            "--allow-existing-auth",
            "--json",
        ],
        None,
    );
    assert_eq!(
        no_yes.status.code(),
        Some(2),
        "MF-21: --allow-existing-auth without --yes MUST exit 2; stdout={} stderr={}",
        String::from_utf8_lossy(&no_yes.stdout),
        String::from_utf8_lossy(&no_yes.stderr)
    );
    let nyj: Value = serde_json::from_slice(&no_yes.stdout).unwrap();
    assert_eq!(nyj["ok"], false);
    assert_eq!(nyj["error"]["code"], "usage");
    assert_eq!(nyj["error"]["exit_code"], 2);
    assert_eq!(nyj["error"]["stage"], "selftest");
    assert!(String::from_utf8_lossy(&no_yes.stderr).contains("model usage charges"));

    // 3. All 4 live existing-auth clients + `all` with `--yes` OR `--confirm-paid` alone MUST exit 2
    //    with the exact Ruling #147 JSON error on stdout and notice on stderr.
    for (cli, paid_flag) in [
        ("codex", "--yes"),
        ("agy", "--yes"),
        ("claude", "--confirm-paid"),
        ("grok", "--yes"),
        ("all", "--confirm-paid"),
    ] {
        let out = run_detached_prod(
            &[
                "selftest", "--host", "herdr", "--client", cli, paid_flag, "--json",
            ],
            None,
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "MF-21: live {cli} with {paid_flag} alone MUST exit 2; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["error"]["code"], "usage");
        assert_eq!(doc["error"]["exit_code"], 2);
        assert_eq!(doc["error"]["stage"], "selftest");
        assert_eq!(
            doc["error"]["message"],
            "selftest requires separate authorization to reuse existing authenticated client profiles via /dev/tty or --allow-existing-auth."
        );
        assert_eq!(
            doc["error"]["next_step"],
            "Re-run interactively and confirm existing authentication reuse, or pass --allow-existing-auth in addition to paid-model confirmation."
        );
    }

    // 4. Piped stdin `"y\ny\n"` MUST NOT bypass `/dev/tty` for paid OR existing-auth confirmation!
    let piped_paid = run_detached_prod(
        &["selftest", "--host", "herdr", "--client", "codex", "--json"],
        Some(b"y\ny\n"),
    );
    assert_eq!(
        piped_paid.status.code(),
        Some(2),
        "MF-21: piped stdin must NOT bypass paid /dev/tty gate"
    );
    let piped_auth = run_detached_prod(
        &[
            "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
        ],
        Some(b"y\n"),
    );
    assert_eq!(
        piped_auth.status.code(),
        Some(2),
        "MF-21: piped stdin must NOT bypass existing-auth /dev/tty gate"
    );
    let paj: Value = serde_json::from_slice(&piped_auth.stdout).unwrap();
    assert_eq!(
        paj["error"]["message"],
        "selftest requires separate authorization to reuse existing authenticated client profiles via /dev/tty or --allow-existing-auth."
    );
    assert!(
        !sb.mock_state.join("herdr.log").exists(),
        "auth-gate rejections MUST execute ZERO host commands"
    );
}

/// Regression test for Codex ruling #184 §3 (2-stage HOLD + explicit RELEASE S3):
/// - Delayed Stage B still passes cleanly with strict `["selftest-b", "selftest-a"]` order.
/// - Immediate premature reply during Stage A HOLD fails fast with `s3_a_answered_early`.
#[test]
fn s3_two_stage_hold_release_handles_delayed_b_and_rejects_early_a_reply() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.install_mock_client("agy", "agy 0.1.0-mock");

    // 1. Delayed B on `hc` MUST pass with strict reverse order `["selftest-b", "selftest-a"]`!
    fs::write(sb.mock_state.join("mock_mode"), "delayed_b_s3").unwrap();
    let ok_out = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "agy", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "delayed B S3 MUST pass; stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    let s3_ok = ok_json["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "concurrent_reverse_order")
        .unwrap();
    assert_eq!(s3_ok["status"], "pass");
    assert_eq!(
        s3_ok["reply_order"],
        serde_json::json!(["selftest-b", "selftest-a"])
    );

    // 2. Premature reply during Stage A HOLD MUST fail with `s3_a_answered_early`!
    fs::write(sb.mock_state.join("mock_mode"), "early_s3_a").unwrap();
    let early_out = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "agy", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        early_out.status.code(),
        Some(13),
        "early A reply during HOLD MUST fail (exit 13); stdout={}",
        String::from_utf8_lossy(&early_out.stdout)
    );
    let ej: Value = serde_json::from_slice(&early_out.stdout).unwrap();
    assert_eq!(ej["status"], "fail");
    let s3_early = ej["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "concurrent_reverse_order")
        .unwrap();
    assert_eq!(s3_early["status"], "fail");
    assert_eq!(s3_early["reason_code"], "s3_a_answered_early");
}

/// Regression test for Codex ruling #205 Issue A (`agy 1.5.30` effective permission preflight):
/// - Exact `agy 1.5.30` with user's 14 allows + 4 denies + `always-proceed` + `allowNonWorkspaceAccess: true`
///   and clean shared `config.json` PASSES preflight and runs end-to-end.
/// - Shared `~/.gemini/config/config.json` with `AGENT_PERMISSION_PRESET_TURBO` or
///   `AGENT_SETTING_POLICY_ALLOW` BLOCKS pre-launch (exit 13, 0 resources created, 0 host mutations)
///   even on verified `agy 1.5.30`.
/// - Unknown version (`1.5.31`) with disk `always-proceed` BLOCKS pre-launch (exit 13, 0 resources).
#[test]
fn issue_a_agy_1530_effective_permissions_allows_replaced_settings_and_blocks_shared_turbo_and_unknown_version()
 {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_client("agy", "1.5.30");

    fs::create_dir_all(sb.home_dir.join(".gemini/antigravity-cli")).unwrap();
    fs::create_dir_all(sb.home_dir.join(".gemini/config")).unwrap();
    let user_settings_path = sb.home_dir.join(".gemini/antigravity-cli/settings.json");
    let user_settings_raw = serde_json::to_string_pretty(&serde_json::json!({
        "toolPermission": "always-proceed",
        "allowNonWorkspaceAccess": true,
        "agentMode": "auto",
        "trustedWorkspaces": ["/Users/example/other"],
        "statusLine": { "enabled": true, "command": "echo status" },
        "permissions": {
            "allow": [
                "command(*)", "command(git checkout)", "command(patmat)", "command(ls)",
                "command(cat)", "command(rg)", "command(cargo)", "command(npm)",
                "mcp(a)", "mcp(b)", "mcp(c)", "mcp(d)", "read_url(*)", "write_file(*)"
            ],
            "deny": ["command(sudo)", "command(dd)", "command(mkfs)", "command(shutdown)"]
        }
    }))
    .unwrap();
    fs::write(&user_settings_path, &user_settings_raw).unwrap();
    let shared_cfg_path = sb.home_dir.join(".gemini/config/config.json");

    // 1. Shared config.json with TURBO + ALLOW MUST BLOCK on verified `agy 1.5.30` with 0 resources!
    let turbo_raw = r#"{"permissionPreset":"AGENT_PERMISSION_PRESET_TURBO","nonWorkspaceFileAccessPolicy":"AGENT_SETTING_POLICY_ALLOW","permissionGrantsV2Migrated":true}"#;
    fs::write(&shared_cfg_path, turbo_raw).unwrap();
    let turbo_out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "agy", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(turbo_out.status.code(), Some(13));
    let tj: Value = serde_json::from_slice(&turbo_out.stdout).unwrap();
    assert_eq!(tj["status"], "unverified");
    assert_eq!(tj["combinations"][0]["reason_code"], "blocked");
    assert_eq!(tj["cleanup"]["created"], 0);
    assert!(
        tj["combinations"][0]["message"]
            .as_str()
            .unwrap_or("")
            .contains("AGENT_PERMISSION_PRESET_TURBO"),
        "expected TURBO block message, got {tj}"
    );
    let herdr_log_before = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    assert!(!herdr_log_before.contains("workspace create"));
    assert_eq!(
        fs::read_to_string(&user_settings_path).unwrap(),
        user_settings_raw
    );
    assert_eq!(fs::read_to_string(&shared_cfg_path).unwrap(), turbo_raw);

    // 2. Clean shared config.json + 14-allow CLI settings.json on verified `agy 1.5.30` -> PASSES!
    fs::write(
        &shared_cfg_path,
        r#"{"permissionPreset":"AGENT_PERMISSION_PRESET_REVIEW","nonWorkspaceFileAccessPolicy":"AGENT_SETTING_POLICY_DENY"}"#,
    )
    .unwrap();
    let pass_out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "agy", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        pass_out.status.code(),
        Some(0),
        "verified agy 1.5.30 with neutralized CLI settings and clean shared config must pass; stdout={} stderr={}",
        String::from_utf8_lossy(&pass_out.stdout),
        String::from_utf8_lossy(&pass_out.stderr)
    );
    let pj: Value = serde_json::from_slice(&pass_out.stdout).unwrap();
    assert_eq!(pj["status"], "pass");
    assert_eq!(
        fs::read_to_string(&user_settings_path).unwrap(),
        user_settings_raw
    );

    // 3. Unknown version (`1.5.31`) with same 14-allow CLI settings.json -> BLOCKS (exit 13, 0 resources)!
    sb.install_mock_client("agy", "1.5.31");
    let _ = fs::remove_file(sb.mock_state.join("herdr.log"));
    let unk_out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "agy", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(unk_out.status.code(), Some(13));
    let uj: Value = serde_json::from_slice(&unk_out.stdout).unwrap();
    assert_eq!(uj["status"], "unverified");
    assert_eq!(uj["combinations"][0]["reason_code"], "blocked");
    assert_eq!(uj["cleanup"]["created"], 0);
}

/// Regression test for the live `codex × herdr` S3 Stage A `s3_a_receipt_missing` bug (`st_940c7b00`):
/// - When `herdr agent prompt` returns `agent_prompt_stalled` (`delivery=unknown`), Codex collapses
///   the raw prompt into `[Pasted Content 312 chars]`, and prints `HOLD_ACK` with 80-col wrapped
///   `ask_id` and 64-char `marker` across `│ ` gutters, S3 Stage A receipt MUST be observed and
///   S3 MUST pass with strict `["selftest-b", "selftest-a"]` reverse order!
/// - When Stage A receipt is genuinely absent on responder, S3 MUST still fail with `s3_a_receipt_missing`!
#[test]
fn codex_herdr_s3_a_stalled_pasted_wrapped_hold_ack_passes_and_missing_receipt_still_fails() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_codex();

    // 1. Stalled delivery + pasted collapse + 80-col gutter-wrapped HOLD_ACK -> PASSES S3!
    fs::write(sb.mock_state.join("mock_mode"), "s3_pasted_wrapped_stalled").unwrap();
    let ok_out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "codex x herdr S3 with wrapped HOLD_ACK after agent_prompt_stalled must pass; stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    let s3_ok = ok_json["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "concurrent_reverse_order")
        .unwrap();
    assert_eq!(s3_ok["status"], "pass");
    assert_eq!(
        s3_ok["reply_order"],
        serde_json::json!(["selftest-b", "selftest-a"])
    );

    // 2. Truly missing Stage A receipt -> MUST still fail with `s3_a_receipt_missing`!
    fs::write(sb.mock_state.join("mock_mode"), "s3_missing_receipt").unwrap();
    let miss_out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
        ])
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "10")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        miss_out.status.code(),
        Some(13),
        "s3_missing_receipt must exit 13; stdout={} stderr={}",
        String::from_utf8_lossy(&miss_out.stdout),
        String::from_utf8_lossy(&miss_out.stderr)
    );
    let mj: Value = serde_json::from_slice(&miss_out.stdout).unwrap();
    let s3_miss = mj["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "concurrent_reverse_order")
        .unwrap();
    assert_eq!(s3_miss["status"], "fail", "{mj}");
    assert_eq!(s3_miss["reason_code"], "s3_a_receipt_missing", "{mj}");
}

/// Regression test for Codex ruling #221 (`ruling_seq220.md`):
/// - Normal 2-stage S4 (`HOLD -> Arm (0->1) -> Cancel (1->0) -> RELEASE`) passes on non-ACP (`hc × agy`)
///   and populates full `s4_evidence` with strict `waiter_cancelled_at_ms < reply_saved_at_ms`.
/// - `codex × herdr` with `agent_prompt_stalled` (`delivery=unknown`) + wrapped `HOLD_ACK` passes S4
///   via `selftest_unknown_wait` (`0 -> 1 -> 0`) without resending the ask.
/// - Premature reply during `S4-HOLD` (`early_s4`) FAILS on non-ACP (`hc × agy` AND `herdr × codex`)
///   with `s4_answered_before_cancel` (proving deletion of the old non-ACP fallback).
/// - Missing `S4-HOLD` receipt (`s4_missing_receipt`) FAILS with `s4_hold_receipt_missing`.
#[test]
fn ruling_221_s4_two_stage_hold_cancel_release_ordinary_unknown_and_negative_cases() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.install_mock_codex();
    sb.install_mock_client("agy", "agy 0.1.0-mock");

    // 1. Normal `hc × agy`: strict 2-stage S4 with `ordinary_get_result`, `0 -> 1 -> 0`, `<` timing!
    let ok_out = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "agy", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "hc x agy S4 must pass; stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    let s4_ok = ok_json["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "stop_waiter_reconnect")
        .unwrap();
    assert_eq!(s4_ok["status"], "pass");
    let ev = &s4_ok["s4_evidence"];
    assert_eq!(ev["hold_receipt_observed"], true);
    assert_eq!(ev["hold_pending_verified"], true);
    assert_eq!(ev["waiter_observation_mode"], "ordinary_get_result");
    assert_eq!(ev["ask_waiter_count_before"], 0);
    assert_eq!(ev["ask_waiter_count_armed"], 1);
    assert_eq!(ev["ask_waiter_count_after_cancel"], 0);
    assert_eq!(ev["client_cancelled"], true);
    assert_eq!(ev["daemon_released"], true);
    assert_eq!(ev["pending_after_cancel"], true);
    assert_eq!(ev["release_submitted"], true);
    assert_eq!(ev["reconnect_sha256_match"], true);
    assert_eq!(ev["cross_check_sha256_match"], true);
    assert_eq!(ev["daemon_id_before"], ev["daemon_id_after"]);
    assert!(
        ev["waiter_cancelled_at_ms"].as_i64().unwrap() < ev["reply_saved_at_ms"].as_i64().unwrap(),
        "must satisfy strict waiter_cancelled_at < reply.saved_at: {ev}"
    );

    // 2. `codex × herdr` with `agent_prompt_stalled` (`delivery=unknown`) + wrapped `HOLD_ACK`:
    //    uses `selftest_unknown_wait` and proves real `0 -> 1 -> 0` waiter cancellation!
    fs::write(sb.mock_state.join("mock_mode"), "s3_pasted_wrapped_stalled").unwrap();
    let unk_out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        unk_out.status.code(),
        Some(0),
        "codex x herdr delivery=unknown S4 with attributed HOLD_ACK must pass; stdout={} stderr={}",
        String::from_utf8_lossy(&unk_out.stdout),
        String::from_utf8_lossy(&unk_out.stderr)
    );
    let uj: Value = serde_json::from_slice(&unk_out.stdout).unwrap();
    let s4_unk = uj["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "stop_waiter_reconnect")
        .unwrap();
    assert_eq!(s4_unk["status"], "pass");
    assert_eq!(
        s4_unk["s4_evidence"]["waiter_observation_mode"],
        "selftest_unknown_wait"
    );
    assert_eq!(s4_unk["s4_evidence"]["ask_waiter_count_before"], 0);
    assert_eq!(s4_unk["s4_evidence"]["ask_waiter_count_armed"], 1);
    assert_eq!(s4_unk["s4_evidence"]["ask_waiter_count_after_cancel"], 0);
    assert!(
        s4_unk["s4_evidence"]["waiter_cancelled_at_ms"]
            .as_i64()
            .unwrap()
            < s4_unk["s4_evidence"]["reply_saved_at_ms"].as_i64().unwrap()
    );

    // 3. Premature early reply during S4-HOLD MUST FAIL on non-ACP (NO fallback!) on BOTH hc and herdr!
    fs::write(sb.mock_state.join("mock_mode"), "early_s4").unwrap();
    for (host, client) in [("hc", "agy"), ("herdr", "codex")] {
        let early_out = sb
            .cmd(&[
                "selftest", "--host", host, "--client", client, "--yes", "--json",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            early_out.status.code(),
            Some(13),
            "early_s4 on {host} x {client} MUST fail (no fallback); stdout={}",
            String::from_utf8_lossy(&early_out.stdout)
        );
        let ej: Value = serde_json::from_slice(&early_out.stdout).unwrap();
        let s4_e = ej["scenarios"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == "stop_waiter_reconnect")
            .unwrap();
        assert_eq!(s4_e["status"], "fail");
        assert_eq!(s4_e["reason_code"], "s4_answered_before_cancel");
    }

    // 4. Missing S4 HOLD receipt MUST FAIL with `s4_hold_receipt_missing`!
    fs::write(sb.mock_state.join("mock_mode"), "s4_missing_receipt").unwrap();
    let miss_out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
        ])
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "10")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        miss_out.status.code(),
        Some(13),
        "s4_missing_receipt must exit 13; stdout={} stderr={}",
        String::from_utf8_lossy(&miss_out.stdout),
        String::from_utf8_lossy(&miss_out.stderr)
    );
    let mj: Value = serde_json::from_slice(&miss_out.stdout).unwrap();
    let s4_m = mj["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "stop_waiter_reconnect")
        .unwrap();
    assert_eq!(s4_m["status"], "fail", "{mj}");
    assert_eq!(s4_m["reason_code"], "s4_hold_receipt_missing", "{mj}");
}

/// Regression test for Codex ruling #221 (`ruling_seq220.md`):
/// - Ordinary IPC `get_result` releases its daemon waiter promptly on socket drop while leaving the
///   ask pending.
/// - Ordinary IPC `get_result` on `delivery=unknown` returns immediately and CANNOT masquerade as
///   a blocking wait (`ask_waiters` stays 0).
/// - Selftest-only `observe_pending_wait` rejects `attributed_receipt_verified=false` and
///   unauthorized peers, and when authorized with verified receipt arms `0 -> 1` and releases
///   `1 -> 0` promptly on socket drop.
#[test]
fn ruling_221_ordinary_get_result_socket_drop_and_delivery_unknown_semantics() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();

    // Seed default mock herdr session with 3 agents (`selftest-a`, `selftest-b`, `selftest-r`).
    let sess_dir = sb.mock_state.join("herdr_sessions");
    fs::create_dir_all(&sess_dir).unwrap();
    let sock_path = sess_dir.join("default.sock");
    fs::write(&sock_path, "").unwrap();
    fs::write(
        sess_dir.join("default.json"),
        json!({
            "default": true,
            "name": "default",
            "running": true,
            "socket_path": sock_path.to_string_lossy(),
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("agents_default.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1",
                        "name": "selftest-a",
                        "agent": "codex",
                        "agent_status": "idle",
                        "cwd": "/tmp",
                        "state_change_seq": 1,
                        "agent_session": { "value": "sess-a" },
                        "tokens": { "name": "selftest-a" }
                    },
                    {
                        "pane_id": "w1:p2",
                        "name": "selftest-b",
                        "agent": "codex",
                        "agent_status": "idle",
                        "cwd": "/tmp",
                        "state_change_seq": 1,
                        "agent_session": { "value": "sess-b" },
                        "tokens": { "name": "selftest-b" }
                    },
                    {
                        "pane_id": "w1:p3",
                        "name": "selftest-r",
                        "agent": "codex",
                        "agent_status": "idle",
                        "cwd": "/tmp",
                        "state_change_seq": 1,
                        "agent_session": { "value": "sess-r" },
                        "tokens": { "name": "selftest-r" }
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // Start isolated daemon cleanly.
    let mut daemon = sb
        .cmd(&["daemon", "run"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let dl_start = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_start {
        if UnixStream::connect(&sb.socket_path).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(UnixStream::connect(&sb.socket_path).is_ok());

    let rpc = |method: &str, params: Value| -> Value {
        let stream = UnixStream::connect(&sb.socket_path).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        writeln!(
            writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "hello",
                "params": { "proto": 1, "client_version": "0.1.0", "client_kind": "selftest" }
            })
        )
        .unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();

        writeln!(
            writer,
            "{}",
            json!({ "jsonrpc": "2.0", "id": 2, "method": method, "params": params })
        )
        .unwrap();
        writer.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let claims_for = |pane: &str| {
        json!({
            "host": "herdr",
            "pane_id": pane,
            "socket_path": sock_path.to_string_lossy(),
        })
    };

    // Upsert `selftest-b` instance into store via `who` so Q16 participant auth tests a live non-participant.
    let _ = rpc("who", json!({ "caller": claims_for("w1:p2"), "args": {} }));

    // F3: Direct `selftest` RPC without policy + authenticated run MUST be rejected (`auth_denied`)!
    let unauth_direct = rpc(
        "selftest",
        json!({
            "action": "ask_waiter_count",
            "ask_id": "dummy",
            "caller": claims_for("w1:p1"),
        }),
    );
    assert_eq!(unauth_direct["error"]["data"]["code"], "auth_denied");

    // Allowlist this Cargo test harness binary in isolated test_mode and mint an F3 run grant.
    let harness_exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let policy_path = sb.state_dir.join("test_selftest_policy.json");
    fs::write(
        &policy_path,
        serde_json::to_string_pretty(&json!({
            "allowed_executables": [harness_exe.to_string_lossy()],
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();

    let begin_resp = rpc(
        "selftest",
        json!({
            "action": "run_begin",
            "run_id": "st_s4waiter00000000000000000001",
            "allowed_hosts": ["herdr"],
            "allowed_ops": ["register_resource", "ask_waiter_count", "observe_pending_wait", "run_end"],
            "allow_existing_auth": false,
            "ttl_secs": 300,
        }),
    );
    assert!(
        begin_resp.get("error").is_none(),
        "run_begin failed: {begin_resp}"
    );
    let run_id = begin_resp["result"]["run_id"].as_str().unwrap().to_string();
    let auth_token = begin_resp["result"]["auth_token"]
        .as_str()
        .unwrap()
        .to_string();
    for pane in ["w1:p1", "w1:p2"] {
        let reg = rpc(
            "selftest",
            json!({
                "action": "run_register_resource",
                "run_id": run_id,
                "auth_token": auth_token,
                "host": "herdr",
                "endpoint": sock_path.to_string_lossy(),
                "host_generation": "sock:test",
                "pane_id": pane,
                "kind": "herdr_pane",
            }),
        );
        assert!(
            reg.get("error").is_none(),
            "register_resource {pane} failed: {reg}"
        );
    }

    // 1. Submit delivered pending ask (`Selftest S4-HOLD` -> mock herdr holds without replying!).
    let ask_deliv_resp = rpc(
        "ask",
        json!({
            "operation_id": "op_11111111111111111111111111111111",
            "caller": claims_for("w1:p1"),
            "args": {
                "to": "selftest-r",
                "subject": "s4-deliv",
                "body": "Selftest S4-HOLD Run r1 Marker PM1-deliv"
            }
        }),
    );
    let ask_deliv = ask_deliv_resp["result"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected ask id, got {ask_deliv_resp}"))
        .to_string();
    assert_eq!(ask_deliv_resp["result"]["delivery"], "delivered");

    // Arm ordinary `get_result(wait_seconds=25)` on raw socket, verify 0 -> 1, drop socket -> 1 -> 0!
    let wait_stream = UnixStream::connect(&sb.socket_path).unwrap();
    {
        let mut reader = BufReader::new(wait_stream.try_clone().unwrap());
        let mut writer = wait_stream.try_clone().unwrap();
        writeln!(
            writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "hello",
                "params": { "proto": 1, "client_version": "0.1.0", "client_kind": "selftest" }
            })
        )
        .unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        writeln!(
            writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "get_result",
                "params": {
                    "caller": claims_for("w1:p1"),
                    "args": { "id": ask_deliv, "wait_seconds": 25 }
                }
            })
        )
        .unwrap();
        writer.flush().unwrap();
    }

    let poll_ask_waiters = |ask_id: &str, expected: u64| -> Value {
        let dl = Instant::now() + Duration::from_secs(3);
        let mut last = Value::Null;
        while Instant::now() < dl {
            last = rpc(
                "selftest",
                json!({
                    "action": "ask_waiter_count",
                    "run_id": run_id,
                    "auth_token": auth_token,
                    "ask_id": ask_id,
                    "caller": claims_for("w1:p1"),
                }),
            );
            if last["result"]["ask_waiters"].as_u64() == Some(expected) {
                return last;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("expected ask_waiters={expected} for {ask_id}, last={last}");
    };

    let armed = poll_ask_waiters(&ask_deliv, 1);
    assert_eq!(armed["result"]["active_waiters"], 1);
    let t_drop = Instant::now();
    let _ = wait_stream.shutdown(std::net::Shutdown::Both);
    drop(wait_stream);
    let released = poll_ask_waiters(&ask_deliv, 0);
    assert!(t_drop.elapsed() < Duration::from_secs(2));
    assert_eq!(released["result"]["active_waiters"], 0);
    assert_eq!(released["result"]["answer"], "pending");
    assert_eq!(released["result"]["has_reply"], false);

    // 2. Submit `delivery=unknown` ask via `s3_pasted_wrapped_stalled` (`agent_prompt_stalled`).
    fs::write(sb.mock_state.join("mock_mode"), "s3_pasted_wrapped_stalled").unwrap();
    let ask_unk_resp = rpc(
        "ask",
        json!({
            "operation_id": "op_22222222222222222222222222222222",
            "caller": claims_for("w1:p1"),
            "args": {
                "to": "selftest-r",
                "subject": "s4-unk",
                "body": "Selftest S4-HOLD Run r2 Marker PM1-unk"
            }
        }),
    );
    let ask_unk = ask_unk_resp["error"]["data"]["request_id"]
        .as_str()
        .unwrap_or_else(|| panic!("delivery_unknown error carries request_id, got {ask_unk_resp}"))
        .to_string();
    assert_eq!(ask_unk_resp["error"]["data"]["code"], "delivery_unknown");

    // 2a. Ordinary `get_result(wait_seconds=15)` MUST return IMMEDIATELY without arming a waiter!
    let t_ord = Instant::now();
    let ord_unk = rpc(
        "get_result",
        json!({
            "caller": claims_for("w1:p1"),
            "args": { "id": ask_unk, "wait_seconds": 15 }
        }),
    );
    assert!(
        t_ord.elapsed() < Duration::from_secs(2),
        "ordinary get_result on delivery=unknown MUST return immediately, took {:?}",
        t_ord.elapsed()
    );
    assert_eq!(ord_unk["result"]["delivery"], "unknown");
    assert_eq!(ord_unk["result"]["error"]["code"], "delivery_unknown");
    let snap_unk_0 = poll_ask_waiters(&ask_unk, 0);
    assert_eq!(snap_unk_0["result"]["active_waiters"], 0);

    // 2b. `observe_pending_wait` MUST reject `attributed_receipt_verified=false` and unauthorized peer!
    let no_receipt = rpc(
        "selftest",
        json!({
            "action": "observe_pending_wait",
            "run_id": run_id,
            "auth_token": auth_token,
            "ask_id": ask_unk,
            "wait_seconds": 5,
            "attributed_receipt_verified": false,
            "caller": claims_for("w1:p1"),
        }),
    );
    assert_eq!(no_receipt["error"]["data"]["code"], "invalid_argument");

    let unauth_obs = rpc(
        "selftest",
        json!({
            "action": "observe_pending_wait",
            "run_id": run_id,
            "auth_token": auth_token,
            "ask_id": ask_unk,
            "wait_seconds": 5,
            "attributed_receipt_verified": true,
            "caller": claims_for("w1:p2"),
        }),
    );
    assert_eq!(unauth_obs["error"]["data"]["code"], "not_authorized");

    // 2c. Authorized `observe_pending_wait` with `attributed_receipt_verified=true` arms 0 -> 1
    //     and releases 1 -> 0 promptly on socket drop!
    let unk_stream = UnixStream::connect(&sb.socket_path).unwrap();
    {
        let mut reader = BufReader::new(unk_stream.try_clone().unwrap());
        let mut writer = unk_stream.try_clone().unwrap();
        writeln!(
            writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "hello",
                "params": { "proto": 1, "client_version": "0.1.0", "client_kind": "selftest" }
            })
        )
        .unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        writeln!(
            writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "selftest",
                "params": {
                    "action": "observe_pending_wait",
                    "run_id": run_id,
                    "auth_token": auth_token,
                    "ask_id": ask_unk,
                    "wait_seconds": 25,
                    "attributed_receipt_verified": true,
                    "caller": claims_for("w1:p1"),
                }
            })
        )
        .unwrap();
        writer.flush().unwrap();
    }
    let unk_armed = poll_ask_waiters(&ask_unk, 1);
    assert_eq!(unk_armed["result"]["active_waiters"], 1);
    let _ = unk_stream.shutdown(std::net::Shutdown::Both);
    drop(unk_stream);
    let unk_rel = poll_ask_waiters(&ask_unk, 0);
    assert_eq!(unk_rel["result"]["active_waiters"], 0);
    assert_eq!(unk_rel["result"]["answer"], "pending");

    sb.stop_daemon();
    let _ = daemon.wait();
}

/// Regression test for Codex ruling #221 Question 2 (`ruling_seq220.md`):
/// - Verified `agy 1.5.30` with the host's nested `userSettings` 4-field fixture in
///   `~/.gemini/config/config.json` MUST fail closed (`status="unverified"`, `reason_code="blocked"`,
///   exit 13, `cleanup.created=0`, zero workspace/pane/client launch, zero dotfile mutation) EVEN
///   when `--allow-existing-auth` is passed, and MUST report exact dotted field paths.
/// - `userSettings.globalPermissionGrants.allow` MUST also block pre-launch (exit 13, 0 resources).
#[test]
fn ruling_221_agy_1530_nested_user_settings_blocks_zero_resources_even_with_allow_existing_auth() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_client("agy", "1.5.30");

    fs::create_dir_all(sb.home_dir.join(".gemini/antigravity-cli")).unwrap();
    fs::create_dir_all(sb.home_dir.join(".gemini/config")).unwrap();
    let user_settings_path = sb.home_dir.join(".gemini/antigravity-cli/settings.json");
    let user_settings_raw = serde_json::to_string_pretty(&json!({
        "toolPermission": "always-proceed",
        "allowNonWorkspaceAccess": true,
        "permissions": {
            "allow": ["command(*)", "command(patmat)"],
            "deny": ["command(sudo)"]
        }
    }))
    .unwrap();
    fs::write(&user_settings_path, &user_settings_raw).unwrap();

    let shared_cfg_path = sb.home_dir.join(".gemini/config/config.json");
    let host_like_raw = serde_json::to_string_pretty(&json!({
        "userSettings": {
            "permissionPreset": "AGENT_PERMISSION_PRESET_TURBO",
            "nonWorkspaceFileAccessPolicy": "AGENT_SETTING_POLICY_ALLOW",
            "autoExecutionPolicy": "CASCADE_COMMANDS_AUTO_EXECUTION_EAGER",
            "enableTerminalSandbox": false,
            "permissionGrantsV2Migrated": true
        }
    }))
    .unwrap();
    fs::write(&shared_cfg_path, &host_like_raw).unwrap();

    let out = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "agy",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(13),
        "nested userSettings MUST fail closed with exit 13; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["status"], "unverified");
    assert_eq!(doc["combinations"][0]["reason_code"], "blocked");
    assert_eq!(doc["cleanup"]["created"], 0);
    let msg = doc["combinations"][0]["message"].as_str().unwrap_or("");
    for expected in [
        "userSettings.permissionPreset",
        "userSettings.nonWorkspaceFileAccessPolicy",
        "userSettings.autoExecutionPolicy",
        "userSettings.enableTerminalSandbox",
    ] {
        assert!(
            msg.contains(expected),
            "expected dotted path {expected} in message={msg}"
        );
    }
    let herdr_log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    assert!(
        !herdr_log.contains("session new")
            && !herdr_log.contains("workspace create")
            && !herdr_log.contains("agent start"),
        "blocked agy preflight MUST create 0 workspaces/panes/agents; herdr.log={herdr_log}"
    );
    assert_eq!(
        fs::read_to_string(&user_settings_path).unwrap(),
        user_settings_raw
    );
    assert_eq!(fs::read_to_string(&shared_cfg_path).unwrap(), host_like_raw);

    // Also verify `userSettings.globalPermissionGrants.allow` fails closed with exit 13 & 0 resources!
    let grants_raw = serde_json::to_string_pretty(&json!({
        "userSettings": {
            "globalPermissionGrants": {
                "allow": ["command(bash)"]
            }
        }
    }))
    .unwrap();
    fs::write(&shared_cfg_path, &grants_raw).unwrap();
    let _ = fs::remove_file(sb.mock_state.join("herdr.log"));
    let grants_out = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "agy",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(grants_out.status.code(), Some(13));
    let gj: Value = serde_json::from_slice(&grants_out.stdout).unwrap();
    assert_eq!(gj["status"], "unverified");
    assert_eq!(gj["combinations"][0]["reason_code"], "blocked");
    assert_eq!(gj["cleanup"]["created"], 0);
    assert!(
        gj["combinations"][0]["message"]
            .as_str()
            .unwrap_or("")
            .contains("userSettings.globalPermissionGrants.allow"),
        "expected userSettings.globalPermissionGrants.allow in {gj}"
    );
    assert_eq!(fs::read_to_string(&shared_cfg_path).unwrap(), grants_raw);
}

/// F16(b) + F12(b) offline integration matrix:
/// - Expired auth -> `status="unverified"`, `reason_code="blocked"`, `block_reason="authentication_required"`, exit 13, S1 early-stop (zero S2/S3/S4 prompts)
/// - Billing -> `block_reason="billing"`, exit 13, S1 early-stop
/// - Quota/rate-limit -> `block_reason="quota_or_rate_limit"`, exit 13, S1 early-stop
/// - `agy` unsafe configuration -> `block_reason="unsafe_configuration"`, exit 13, 0 resources
/// - Host unavailable vs host unsupported -> distinct `reason_code` (`host_unavailable` vs `host_unsupported`), `block_reason=null`
/// - No-reply (`receipt_only_not_answered`) & wrong-window (`cross_wire_detected`) -> `status="fail"`, `block_reason=null` (never misclassified as blocked)
/// - Keyword-in-body (`"请登录"` / `"Please log in"` / `"payment is past due"` inside normal reply body) -> PASSES with zero false positive!
/// - F12(b) build-time revision & binary identities recorded even outside any git repo!
#[test]
fn f16b_structured_block_reasons_early_stop_host_distinction_and_keyword_in_body_non_trigger() {
    let sb = SelftestSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_client("codex", "0.177.3");
    sb.install_mock_client("agy", "1.5.30");
    let non_git_cwd = TempDir::new().unwrap();

    // 1. Expired auth, billing, and quota/rate-limit -> exact `block_reason`, exit 13, and S1
    //    early-stop proving ZERO paid later scenarios (`scenario_prompts.log` has ONLY 1 S1 prompt)!
    for (mode, expected_block_reason) in [
        ("runtime_block_auth", "authentication_required"),
        ("runtime_block_billing", "billing"),
        ("runtime_block_quota", "quota_or_rate_limit"),
    ] {
        let _ = fs::remove_file(sb.mock_state.join("scenario_prompts.log"));
        fs::write(sb.mock_state.join("mock_mode"), mode).unwrap();
        let out = sb
            .cmd(&[
                "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
            ])
            .current_dir(non_git_cwd.path())
            .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "15")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(13),
            "mode={mode} must exit 13; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["status"], "unverified", "mode={mode}: {doc}");
        assert_eq!(
            doc["block_reason"], expected_block_reason,
            "top-level block_reason for mode={mode}: {doc}"
        );
        let combo = &doc["combinations"][0];
        assert_eq!(combo["status"], "unverified");
        assert_eq!(combo["reason_code"], "blocked");
        assert_eq!(combo["block_reason"], expected_block_reason);
        let scs = combo["scenarios"].as_array().unwrap();
        assert_eq!(scs.len(), 4);
        for sc in scs {
            assert_eq!(sc["status"], "unverified");
            assert_eq!(sc["reason_code"], "blocked");
            assert_eq!(sc["block_reason"], expected_block_reason);
        }
        for later in &scs[1..] {
            assert_eq!(
                later["duration_ms"], 0,
                "S1-blocked early-stop must skip later scenario {later}"
            );
        }
        let prompts =
            fs::read_to_string(sb.mock_state.join("scenario_prompts.log")).unwrap_or_default();
        assert_eq!(
            prompts.lines().count(),
            1,
            "S1 early-stop for mode={mode} MUST prevent S2/S3/S4 prompts; saw:\n{prompts}"
        );

        // F12(b): Build revision + client/daemon binary identities present outside any git repo!
        let crev = doc["client_build_revision"].as_str().unwrap_or("");
        let drev = doc["daemon_build_revision"].as_str().unwrap_or("");
        assert!(!crev.is_empty());
        assert_eq!(crev, drev);
        assert_eq!(doc["client_binary_sha256"].as_str().map(str::len), Some(64));
        assert_eq!(doc["daemon_binary_sha256"].as_str().map(str::len), Some(64));
    }

    // 2. `agy` unsafe configuration -> `block_reason="unsafe_configuration"`, `reason_code="blocked"`, exit 13, 0 resources!
    fs::create_dir_all(sb.home_dir.join(".gemini/config")).unwrap();
    fs::write(
        sb.home_dir.join(".gemini/config/config.json"),
        r#"{"userSettings":{"permissionPreset":"AGENT_PERMISSION_PRESET_TURBO"}}"#,
    )
    .unwrap();
    let agy_out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "agy", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(agy_out.status.code(), Some(13));
    let agy_doc: Value = serde_json::from_slice(&agy_out.stdout).unwrap();
    assert_eq!(agy_doc["status"], "unverified");
    assert_eq!(agy_doc["block_reason"], "unsafe_configuration");
    assert_eq!(agy_doc["combinations"][0]["reason_code"], "blocked");
    assert_eq!(
        agy_doc["combinations"][0]["block_reason"],
        "unsafe_configuration"
    );
    assert_eq!(agy_doc["cleanup"]["created"], 0);

    // 3. Host unavailable vs host unsupported produce distinct `reason_code` and `block_reason: null`.
    for (mode, expected_reason) in [
        ("host_unavailable", "host_unavailable"),
        ("host_unsupported", "host_unsupported"),
    ] {
        fs::write(sb.mock_state.join("mock_mode"), mode).unwrap();
        let out = sb
            .cmd(&[
                "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(13));
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["status"], "fail");
        assert_eq!(doc["combinations"][0]["reason_code"], expected_reason);
        assert!(
            doc["combinations"][0].get("block_reason").is_none()
                || doc["combinations"][0]["block_reason"].is_null(),
            "host error {mode} must not carry block_reason: {doc}"
        );
    }

    // 4. No-reply (`receipt_only`) & wrong-window (`cross_wire`) stay `fail` with `block_reason: null`.
    for (mode, expected_reason) in [
        ("receipt_only", "receipt_only_not_answered"),
        ("cross_wire", "cross_wire_detected"),
    ] {
        fs::write(sb.mock_state.join("mock_mode"), mode).unwrap();
        let deadline_secs = if mode == "receipt_only" { "8" } else { "15" };
        let out = sb
            .cmd(&[
                "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
            ])
            .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", deadline_secs)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(13),
            "mode={mode} must exit 13; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["status"], "fail", "mode={mode}: {doc}");
        assert!(
            doc["combinations"][0]["scenarios"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["reason_code"] == expected_reason),
            "expected {expected_reason} for mode={mode}: {doc}"
        );
        assert!(
            doc["combinations"][0].get("block_reason").is_none()
                || doc["combinations"][0]["block_reason"].is_null(),
            "failure {mode} must not misclassify as block_reason: {doc}"
        );
    }

    // 5. Normal reply body containing `"请登录"` / `"Please log in"` / `"payment is past due"` MUST
    //    NOT false-positive — all 4 scenarios PASS (exit 0, `block_reason: null`)!
    fs::write(
        sb.mock_state.join("mock_mode"),
        "reply_contains_block_keywords",
    )
    .unwrap();
    let prose_out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "codex", "--yes", "--json",
        ])
        .current_dir(non_git_cwd.path())
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "20")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        prose_out.status.code(),
        Some(0),
        "reply body containing login/billing prose MUST pass without false-positive block; stdout={} stderr={}",
        String::from_utf8_lossy(&prose_out.stdout),
        String::from_utf8_lossy(&prose_out.stderr)
    );
    let prose_doc: Value = serde_json::from_slice(&prose_out.stdout).unwrap();
    assert_eq!(prose_doc["status"], "pass");
    assert!(prose_doc.get("block_reason").is_none() || prose_doc["block_reason"].is_null());
}

/// S2 + P5 regression for non-`dsh` `hc` selftest coordinator cleanup:
/// - Transient `server status` failure once recovers on retry and cleans all 4 resources cleanly;
/// - Persistent failure, `"unknown"` sentinel, and replaced core ID forbid ANY `hc kill`/`hc rm`/
///   `hc server stop` and preserve `created == removed + retained.len()`.
#[test]
fn s2_p5_non_dsh_hc_cleanup_retries_transient_status_and_fails_closed_on_unknown_or_replaced_core()
{
    let sb = SelftestSandbox::new();
    sb.install_mock_hc();
    sb.install_mock_client("claude", "2.1.339-mock (Claude Code)");
    let ops_log = sb.mock_state.join("hc_cleanup_ops.log");

    // 1. Transient `hc server status` failure once during `HcSelftestEnv::cleanup` (NOT consumed
    //    during setup backfill!) -> recovers on retry -> all 4 resources removed!
    let status_events_log = sb.mock_state.join("hc_status_events.log");
    let _ = fs::remove_file(&ops_log);
    let _ = fs::remove_file(sb.mock_state.join("hc_status_count"));
    let _ = fs::remove_file(&status_events_log);
    let _ = fs::remove_file(sb.mock_state.join("hc_cleanup_phase_armed"));
    fs::write(sb.mock_state.join("hc_status_mode"), "fail_once_cleanup").unwrap();
    let ok_out = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "claude", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "transient hc status failure recovering on retry must pass; stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_doc: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_doc["cleanup"]["created"], 4);
    assert_eq!(ok_doc["cleanup"]["removed"], 4);
    assert!(ok_doc["cleanup"]["retained"].as_array().unwrap().is_empty());
    assert!(ok_doc["cleanup"]["errors"].as_array().unwrap().is_empty());
    assert!(
        ok_doc["combinations"][0]["workspace_retained"].is_null(),
        "clean teardown without retained resources must remove workspace: {ok_doc}"
    );
    let status_events: Vec<String> = fs::read_to_string(&status_events_log)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    let setup_ok_count = status_events.iter().filter(|e| *e == "setup:ok").count();
    let fail_idx = status_events
        .iter()
        .position(|e| e == "cleanup:fail_once")
        .unwrap_or_else(|| {
            panic!(
                "expected transient status failure during cleanup phase, got events: {status_events:?}"
            )
        });
    let cleanup_ok_after_fail = status_events[fail_idx + 1..]
        .iter()
        .filter(|e| *e == "cleanup:ok")
        .count();
    assert_eq!(
        setup_ok_count, 3,
        "all 3 setup backfill status checks must succeed without consuming cleanup fault: {status_events:?}"
    );
    assert!(
        status_events[..fail_idx].iter().all(|e| e == "setup:ok"),
        "cleanup:fail_once must occur strictly after setup backfill: {status_events:?}"
    );
    assert!(
        cleanup_ok_after_fail >= 2,
        "cleanup must retry & recover from transient status failure (and re-verify before stop): {status_events:?}"
    );
    let ops = fs::read_to_string(&ops_log).unwrap_or_default();
    assert!(
        ops.contains("kill ") && ops.contains("rm ") && ops.contains("server stop "),
        "cleanup must execute kill/rm/server stop after recovering from transient status failure: {ops:?}"
    );

    // 2. Persistent status failure, `"unknown"` core ID, and replaced core ID -> ZERO kill/rm/stop!
    for mode in ["fail", "unknown", "replaced"] {
        let _ = fs::remove_file(&ops_log);
        fs::write(sb.mock_state.join("hc_status_mode"), mode).unwrap();
        let out = sb
            .cmd(&[
                "selftest", "--host", "hc", "--client", "claude", "--yes", "--json",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(13),
            "mode={mode} must fail cleanup (exit 13); stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&ops_log).unwrap_or_default(),
            "",
            "mode={mode} MUST invoke ZERO hc kill / hc rm / hc server stop!"
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["status"], "fail", "mode={mode}: {doc}");
        assert_eq!(
            doc["combinations"][0]["reason_code"], "cleanup_failed",
            "mode={mode}: {doc}"
        );
        let clean = &doc["combinations"][0]["cleanup"];
        let created = clean["created"].as_u64().unwrap();
        let removed = clean["removed"].as_u64().unwrap();
        let retained = clean["retained"].as_array().unwrap();
        assert_eq!(created, 4, "mode={mode}: {clean}");
        assert_eq!(removed, 0, "mode={mode}: {clean}");
        assert_eq!(retained.len() as u64, created, "mode={mode}: {clean}");
        assert!(
            !clean["errors"].as_array().unwrap().is_empty(),
            "mode={mode}: {clean}"
        );
        assert_and_clean_retained_hc_workspace(&doc["combinations"][0], mode);
    }
}

/// R2 regression for real `hc 0.1.23` contract (`hc run --bg --json` omits `"pid"`, while
/// `hc get --json <addr>` emits `"pid"`):
/// - (a) Backfills `(Some(pid), Some(start_us))` from `hc get` (including bounded retry when
///   `hc get` momentarily lacks `pid` while terminal is `live`), persists both into
///   `resources.json`, and completes `hc` cleanup cleanly (`removed == created`, `retained == []`).
/// - (c) When BOTH `hc run` AND `hc get` omit `pid` OR `hc get` returns a PID that fails kernel
///   start-time verification, cleanup STILL fails closed with ZERO `hc kill`/`hc rm`/`hc server stop`
///   and preserves `retained` + `workspace_retained`.
#[test]
fn r2_hc_run_without_pid_backfills_resources_json_and_fails_closed_without_verified_pid() {
    let sb = SelftestSandbox::new();
    sb.install_mock_hc();
    sb.install_mock_client("codex", "codex-cli 0.121.0-mock");
    let ops_log = sb.mock_state.join("hc_cleanup_ops.log");
    let snap_flag = sb.mock_state.join("snapshot_resources_before_kill");
    let snap_path = sb.mock_state.join("resources_before_kill.json");

    // (a) `hc run` omits `pid`, `hc get` omits `pid` once while live then returns real sleep PID:
    //     must persist `(Some(pid), Some(start_us))` into `resources.json` and clean up cleanly!
    let _ = fs::remove_file(&ops_log);
    let _ = fs::remove_file(&snap_path);
    fs::write(&snap_flag, "1").unwrap();
    fs::write(sb.mock_state.join("hc_get_mode"), "omit_pid_once").unwrap();
    let ok_out = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "codex", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = fs::remove_file(&snap_flag);
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "hc run without pid + hc get backfill must pass cleanly; stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_doc: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_doc["status"], "pass", "{ok_doc}");
    assert_eq!(ok_doc["cleanup"]["created"], 4, "{ok_doc}");
    assert_eq!(ok_doc["cleanup"]["removed"], 4, "{ok_doc}");
    assert!(
        ok_doc["cleanup"]["retained"].as_array().unwrap().is_empty(),
        "{ok_doc}"
    );
    assert!(
        ok_doc["cleanup"]["errors"].as_array().unwrap().is_empty(),
        "{ok_doc}"
    );
    assert!(
        ok_doc["combinations"][0]["workspace_retained"].is_null(),
        "clean teardown must remove workspace: {ok_doc}"
    );

    // Inspect exact `resources.json` persisted on disk right before cleanup issued `hc kill`:
    assert!(
        snap_path.is_file(),
        "expected resources.json snapshot before hc kill"
    );
    let manifest_before_kill: Value =
        serde_json::from_str(&fs::read_to_string(&snap_path).unwrap()).unwrap();
    let spawned_pids: std::collections::HashSet<u64> =
        fs::read_to_string(sb.mock_state.join("hc_term_pids.log"))
            .unwrap()
            .lines()
            .filter_map(|l| l.trim().parse::<u64>().ok())
            .collect();
    let term_recs: Vec<&Value> = manifest_before_kill["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["kind"] == "hc_terminal")
        .collect();
    assert_eq!(
        term_recs.len(),
        3,
        "expected 3 hc_terminal records: {manifest_before_kill}"
    );
    for rec in term_recs {
        let pid = rec["process_pid"]
            .as_u64()
            .unwrap_or_else(|| panic!("hc_terminal missing backfilled process_pid: {rec}"));
        let start_us = rec["process_start_us"]
            .as_u64()
            .unwrap_or_else(|| panic!("hc_terminal missing backfilled process_start_us: {rec}"));
        assert!(
            spawned_pids.contains(&pid),
            "backfilled process_pid {pid} not in spawned sleep PIDs {spawned_pids:?}"
        );
        assert!(start_us > 0, "process_start_us must be positive: {rec}");
    }

    // (c) BOTH `hc run` AND `hc get` omit `pid` OR `hc get` returns bogus PID failing start-time
    //     verification -> cleanup STILL fails closed with ZERO kill/rm/server stop and preserves
    //     `retained` + `workspace_retained`!
    for mode in ["omit_pid", "bogus_pid"] {
        let _ = fs::remove_file(&ops_log);
        fs::write(sb.mock_state.join("hc_get_mode"), mode).unwrap();
        // Intentional 2s deadline: `omit_pid` strips `pid` from `hc get`, so scenarios intentionally
        // time out on `IdentityUnverified` while this subtest verifies only fail-closed cleanup.
        let out = sb
            .cmd(&[
                "selftest", "--host", "hc", "--client", "codex", "--yes", "--json",
            ])
            .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "2")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(13),
            "mode={mode} must fail closed (exit 13); stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&ops_log).unwrap_or_default(),
            "",
            "mode={mode} MUST invoke ZERO hc kill / hc rm / hc server stop!"
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["status"], "fail", "mode={mode}: {doc}");
        let clean = &doc["combinations"][0]["cleanup"];
        let created = clean["created"].as_u64().unwrap();
        let removed = clean["removed"].as_u64().unwrap();
        let retained = clean["retained"].as_array().unwrap();
        assert_eq!(created, 4, "mode={mode}: {clean}");
        assert_eq!(removed, 0, "mode={mode}: {clean}");
        assert_eq!(retained.len() as u64, created, "mode={mode}: {clean}");
        assert!(
            !clean["errors"].as_array().unwrap().is_empty(),
            "mode={mode}: {clean}"
        );
        // Verify persisted `resources.json` reflects unverified/missing process identity before cleanup!
        let ws_path = PathBuf::from(
            doc["combinations"][0]["workspace_retained"]
                .as_str()
                .expect("workspace_retained must be preserved"),
        );
        let retained_manifest: Value =
            serde_json::from_str(&fs::read_to_string(ws_path.join("resources.json")).unwrap())
                .unwrap();
        for rec in retained_manifest["resources"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["kind"] == "hc_terminal")
        {
            if mode == "omit_pid" {
                assert!(
                    rec.get("process_pid").is_none() || rec["process_pid"].is_null(),
                    "mode=omit_pid must leave process_pid unset: {rec}"
                );
            }
            assert!(
                rec.get("process_start_us").is_none() || rec["process_start_us"].is_null(),
                "mode={mode} must leave process_start_us unset: {rec}"
            );
        }
        assert_and_clean_retained_hc_workspace(&doc["combinations"][0], mode);
    }
}
