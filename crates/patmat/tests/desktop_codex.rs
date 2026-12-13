//! Isolated end-to-end integration tests for Issue #17 (`[14] Codex Desktop 接入`),
//! exercising the real compiled `patmat-rs mcp --manage --client codex-desktop` binary against
//! an isolated resident daemon and two-host mock workspace (`herdr` + `hc`).
//!
//! These tests prove `ISOLATED MCP PASS` coverage per ruling #83 Parts 1 & 2:
//! 1. Cross-session discovery across `herdr` (`alpha`, `beta`) and `hc`, unique-nonce Q&A,
//!    verified `ChatGPT.app` direct & signed `Codex (Aperitif).app` helper chains, re-query by
//!    original ask ID, and `PATMAT_MCP_LOG` redaction (zero token/body/raw-thread-ID leakage).
//! 2. Concurrent conversation A/B ownership & out-of-order replies (single MCP process with
//!    `x-codex-turn-metadata.thread_id`, A->B->A alternation with zero caching, missing/spoofed
//!    generic `_meta` & `CODEX_THREAD_ID` fallback to `ConnectionLocal`, two concurrent MCP
//!    connections with one waiter cancelled, and ordinary caller snooping rejected).
//! 3. Product-bound pairing enforcement (rejecting ChatGPT Work / wrong bundle / wrong Team ID /
//!    unsigned bundles) and shared `~/.codex/config.toml` non-escalation (rejecting external
//!    `codex` CLI, unsigned bundled `codex-cli/bin/codex`, signed bundled
//!    `CodexCLI.app/Contents/MacOS/codex`, unallowlisted helpers, and ambient ordinary MCP).
//! 4. Disconnect during pending ask, late reply delivery, reconnect re-query by original ask ID,
//!    live revocation disconnecting waiters immediately, fail-closed post-revocation `tools/list`
//!    and `get_result`, and durable history survival after re-pair.
//! 5. Temp-`HOME` TOML registration merge/remove preserving symlinks, `[mcp_servers.patmat]`,
//!    unrelated servers, and zero credentials (NEVER touching real `~/.codex/config.toml`).

#![cfg(feature = "test-support")]

#[path = "common/desktop.rs"]
mod desktop_common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::time::Duration;

use desktop_common::{
    DesktopSandbox, mock_direct_launch_chain, mock_helper_launch_chain, mock_process_node,
    mock_signed_sig, mock_unsigned_sig,
};
use patmat::desktop::codex::{
    CODEX_APERITIF_HELPER_REL_PATH, CODEX_APERITIF_HELPER_SIGNING_ID, CODEX_BUNDLE_ID,
    CODEX_CLIENT_ID, CODEX_TEAM_ID, PROFILE, merge_codex_toml_management_entry,
    remove_codex_toml_management_entry,
};
use patmat::desktop::{
    ConfigIsolation, DesktopProfile, RegistrationFormat, SigningPolicy, VerifiedChain,
    validate_registration_plan,
};
use serde_json::{Value, json};

fn extract_ask_id_for_nonce(sb: &DesktopSandbox, nonce: &str) -> String {
    let delivs = sb.deliveries();
    let entry = delivs
        .iter()
        .find(|d| {
            d["text"]
                .as_str()
                .map(|t| t.contains(nonce))
                .unwrap_or(false)
        })
        .unwrap_or_else(|| panic!("missing delivery containing nonce {nonce}; delivs={delivs:?}"));
    let first_line = entry["text"].as_str().unwrap().lines().next().unwrap();
    let after = first_line
        .strip_prefix("[pat&mat ask ")
        .unwrap_or_else(|| panic!("unexpected ask header line: {first_line}"));
    after.split(']').next().unwrap().to_string()
}

fn chatgpt_aperitif_helper_chain(sb: &DesktopSandbox, app_path: &Path) -> VerifiedChain {
    let helper = mock_process_node(
        2001,
        1000,
        2_000_000,
        app_path.join(CODEX_APERITIF_HELPER_REL_PATH),
        true,
        mock_signed_sig(
            CODEX_APERITIF_HELPER_SIGNING_ID,
            CODEX_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
    );
    mock_helper_launch_chain(
        app_path,
        CODEX_BUNDLE_ID,
        CODEX_TEAM_ID,
        vec![helper],
        &sb.patmat_bin(),
    )
}

fn pair_codex_desktop(sb: &DesktopSandbox) -> std::path::PathBuf {
    sb.approve_cli_auth();
    let app = sb.create_mock_app(
        "ChatGPT",
        CODEX_BUNDLE_ID,
        CODEX_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let chain = mock_direct_launch_chain(&app, CODEX_BUNDLE_ID, CODEX_TEAM_ID, &sb.patmat_bin());
    sb.set_mock_chain(CODEX_CLIENT_ID, &chain);

    let out = sb.pair_desktop(CODEX_CLIENT_ID, &app);
    assert!(
        out.status.success(),
        "codex-desktop pairing failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    app
}

fn tool_names(tools_resp: &Value) -> Vec<String> {
    tools_resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn codex_desktop_two_host_roundtrip_unique_nonce_and_requery() {
    let sb = DesktopSandbox::new();
    let hosts = sb.seed_two_host_roster();
    let app = pair_codex_desktop(&sb);

    // Confirm private 0600 credential exists and capture its token only to verify log redaction.
    let cred_path = sb.state_dir().join("credentials/codex-desktop.token");
    let cred_mode = fs::metadata(&cred_path)
        .expect("codex-desktop token file exists")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(cred_mode, 0o600, "credential file must be mode 0600");
    let raw_token = fs::read_to_string(&cred_path)
        .expect("codex-desktop cred file exists")
        .trim()
        .to_string();
    assert_eq!(
        raw_token.len(),
        64,
        "expected 64-hex-char 256-bit credential"
    );

    // First verify signed `Codex (Aperitif).app` helper chain is accepted by the daemon.
    let helper_chain = chatgpt_aperitif_helper_chain(&sb, &app);
    sb.set_mock_chain(CODEX_CLIENT_ID, &helper_chain);

    let mcp_log = sb.home_dir().join("codex-mcp.log");
    let mcp_log_str = mcp_log.to_string_lossy().into_owned();
    let mut mcp = sb.spawn_manage_mcp(CODEX_CLIENT_ID, &[("PATMAT_MCP_LOG", &mcp_log_str)]);

    let init = mcp.initialize();
    assert!(init.get("result").is_some(), "initialize failed: {init}");
    mcp.send_initialized();

    // Strictly 3 Phase-1 management tools.
    let tools = mcp.tools_list(2);
    assert_eq!(
        tool_names(&tools),
        vec!["list_agents", "ask_agent", "get_result"]
    );

    // Cross-session discovery across herdr (`alpha`, `beta`) and `hc`.
    let list_resp = mcp.call_tool(3, "list_agents", json!({}), None);
    assert_eq!(list_resp["result"]["isError"], json!(false));
    let agents = list_resp["result"]["structuredContent"]["data"]["agents"]
        .as_array()
        .expect("agents array");
    let addresses: Vec<&str> = agents
        .iter()
        .filter_map(|a| a["address"].as_str())
        .collect();
    assert!(
        addresses.contains(&"herdr/alpha/db@w1:p2"),
        "missing herdr/alpha/db: {addresses:?}"
    );
    assert!(
        addresses.contains(&"herdr/beta/db@w1:p2"),
        "missing herdr/beta/db: {addresses:?}"
    );
    assert!(
        addresses.contains(&"hc/app/ops@t1"),
        "missing hc/app/ops: {addresses:?}"
    );

    // Ambiguous bare `db` across herdr/alpha and herdr/beta must fail with target_ambiguous.
    let ambig = mcp.call_tool(
        4,
        "ask_agent",
        json!({
            "to": "db",
            "subject": "Ambiguous target check",
            "body": "Should fail disambiguation",
            "wait_seconds": 0
        }),
        None,
    );
    assert_eq!(ambig["result"]["isError"], json!(true));
    assert_eq!(
        ambig["result"]["structuredContent"]["error"]["code"],
        json!("ambiguous_target")
    );

    // 1. Roundtrip against herdr/alpha/db@w1:p2 with unique nonce & verified Codex thread metadata.
    let herdr_nonce = "CODEX_NONCE_HERDR_17A";
    let raw_thread_herdr = "codex-desktop-secret-thread-herdr";
    mcp.send_tool_call(
        10,
        "ask_agent",
        json!({
            "to": "herdr/alpha/db@w1:p2",
            "subject": "Codex herdr roundtrip",
            "body": format!("Confirm schema marker {herdr_nonce}"),
            "wait_seconds": 15
        }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": raw_thread_herdr } })),
    );
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(5)),
        "expected 1 active waiter for herdr ask"
    );
    let ask_herdr = extract_ask_id_for_nonce(&sb, herdr_nonce);

    let reply_herdr = sb.run_cmd(
        &["reply", &ask_herdr],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p2"),
            ("HERDR_SOCKET_PATH", hosts.herdr_alpha_socket.as_str()),
        ],
        Some("HERDR_ACK_CODEX_17A"),
    );
    assert!(
        reply_herdr.status.success(),
        "herdr reply failed: {}",
        String::from_utf8_lossy(&reply_herdr.stderr)
    );

    let ask_herdr_resp = mcp.recv();
    assert_eq!(ask_herdr_resp["id"], 10);
    let d_herdr = &ask_herdr_resp["result"]["structuredContent"]["data"];
    assert_eq!(d_herdr["id"], ask_herdr);
    assert_eq!(d_herdr["from"]["type"], "management");
    assert_eq!(d_herdr["from"]["id"], "mgr:codex-desktop");
    assert!(d_herdr["from"]["pane_id"].is_null());
    assert!(d_herdr["from"]["session_id"].is_null());
    assert_eq!(d_herdr["reply"]["body"], "HERDR_ACK_CODEX_17A");
    let conv_herdr = d_herdr["from"]["conversation_id"].as_str().unwrap();
    assert!(conv_herdr.starts_with("v_"));
    assert!(!conv_herdr.contains(raw_thread_herdr));

    // Re-query herdr ask by original ask ID.
    let requery_herdr = mcp.call_tool(
        11,
        "get_result",
        json!({ "id": ask_herdr }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": raw_thread_herdr } })),
    );
    assert_eq!(requery_herdr["result"]["isError"], json!(false));
    let rq_d = &requery_herdr["result"]["structuredContent"]["data"];
    assert_eq!(rq_d["id"], ask_herdr);
    assert_eq!(rq_d["reply"]["body"], "HERDR_ACK_CODEX_17A");
    assert_eq!(rq_d["from"]["conversation_id"], conv_herdr);

    // 2. Switch to verified direct ChatGPT.app launch chain and verify `hc/app/ops@t1` roundtrip.
    let direct_chain =
        mock_direct_launch_chain(&app, CODEX_BUNDLE_ID, CODEX_TEAM_ID, &sb.patmat_bin());
    sb.set_mock_chain(CODEX_CLIENT_ID, &direct_chain);

    let hc_nonce = "CODEX_NONCE_HC_17B";
    let raw_thread_hc = "codex-desktop-secret-thread-hc";
    mcp.send_tool_call(
        20,
        "ask_agent",
        json!({
            "to": "hc/app/ops@t1",
            "subject": "Codex hc roundtrip",
            "body": format!("Confirm infra marker {hc_nonce}"),
            "wait_seconds": 15
        }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": raw_thread_hc } })),
    );
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(5)),
        "expected 1 active waiter for hc ask"
    );
    let ask_hc = extract_ask_id_for_nonce(&sb, hc_nonce);

    let reply_hc = sb.run_cmd(
        &["reply", &ask_hc],
        &[("HC_TERMINAL_ID", "t1")],
        Some("HC_ACK_CODEX_17B"),
    );
    assert!(
        reply_hc.status.success(),
        "hc reply failed: {}",
        String::from_utf8_lossy(&reply_hc.stderr)
    );

    let ask_hc_resp = mcp.recv();
    assert_eq!(ask_hc_resp["id"], 20);
    let d_hc = &ask_hc_resp["result"]["structuredContent"]["data"];
    assert_eq!(d_hc["id"], ask_hc);
    assert_eq!(d_hc["reply"]["body"], "HC_ACK_CODEX_17B");
    let conv_hc = d_hc["from"]["conversation_id"].as_str().unwrap();
    assert!(conv_hc.starts_with("v_"));
    assert_ne!(conv_hc, conv_herdr);

    let requery_hc = mcp.call_tool(21, "get_result", json!({ "id": ask_hc }), None);
    assert_eq!(requery_hc["result"]["isError"], json!(false));
    assert_eq!(
        requery_hc["result"]["structuredContent"]["data"]["reply"]["body"],
        "HC_ACK_CODEX_17B"
    );
    assert_eq!(
        requery_hc["result"]["structuredContent"]["data"]["from"]["conversation_id"],
        conv_hc
    );

    mcp.close_and_wait();

    // Redaction check: neither credential token, message bodies/nonces, nor raw thread IDs leak.
    let log_text = fs::read_to_string(&mcp_log).unwrap_or_default();
    assert!(
        !log_text.contains(&raw_token),
        "credential leaked into MCP log"
    );
    assert!(
        !log_text.contains(herdr_nonce),
        "herdr body nonce leaked into MCP log"
    );
    assert!(
        !log_text.contains(hc_nonce),
        "hc body nonce leaked into MCP log"
    );
    assert!(
        !log_text.contains(raw_thread_herdr),
        "raw thread_id leaked into MCP log"
    );
    assert!(
        !log_text.contains(raw_thread_hc),
        "raw thread_id leaked into MCP log"
    );
}

#[test]
fn codex_desktop_concurrent_conversations_ab_out_of_order_and_metadata_isolation() {
    let sb = DesktopSandbox::new();
    let hosts = sb.seed_two_host_roster();
    let _app = pair_codex_desktop(&sb);

    // Pass an inherited CODEX_THREAD_ID env var to prove Codex Desktop NEVER trusts it.
    let mut mcp = sb.spawn_manage_mcp(
        CODEX_CLIENT_ID,
        &[("CODEX_THREAD_ID", "inherited-cli-thread-must-be-ignored")],
    );
    mcp.initialize();
    mcp.send_initialized();

    let thread_a = "codex-conv-A-0196f8a0";
    let thread_b = "codex-conv-B-0196f8b1";
    let nonce_a = "NONCE_CONCURRENT_A_17";
    let nonce_b = "NONCE_CONCURRENT_B_17";

    // Part 1: Two concurrent Codex conversations (A & B) inside ONE MCP process,
    // receiving replies strictly OUT OF ORDER (B replies first, then A).
    mcp.send_tool_call(
        101,
        "ask_agent",
        json!({
            "to": "herdr/alpha/db@w1:p2",
            "subject": "Conversation A ask",
            "body": format!("Payload for A {nonce_a}"),
            "wait_seconds": 15
        }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": thread_a } })),
    );
    mcp.send_tool_call(
        102,
        "ask_agent",
        json!({
            "to": "herdr/beta/db@w1:p2",
            "subject": "Conversation B ask",
            "body": format!("Payload for B {nonce_b}"),
            "wait_seconds": 15
        }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": thread_b } })),
    );

    assert!(
        sb.wait_for_waiters(2, Duration::from_secs(5)),
        "expected 2 concurrent waiters for conv A and conv B"
    );

    let ask_a = extract_ask_id_for_nonce(&sb, nonce_a);
    let ask_b = extract_ask_id_for_nonce(&sb, nonce_b);
    assert_ne!(ask_a, ask_b);

    // Reply B FIRST, then Reply A SECOND (out-of-order).
    assert!(
        sb.run_cmd(
            &["reply", &ask_b],
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p2"),
                ("HERDR_SOCKET_PATH", hosts.herdr_beta_socket.as_str()),
            ],
            Some("ANSWER_ONLY_FOR_CONV_B"),
        )
        .status
        .success()
    );
    assert!(
        sb.run_cmd(
            &["reply", &ask_a],
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p2"),
                ("HERDR_SOCKET_PATH", hosts.herdr_alpha_socket.as_str()),
            ],
            Some("ANSWER_ONLY_FOR_CONV_A"),
        )
        .status
        .success()
    );

    let r1 = mcp.recv();
    let r2 = mcp.recv();
    let (resp_a, resp_b) = if r1["id"] == 101 { (r1, r2) } else { (r2, r1) };
    assert_eq!(resp_a["id"], 101);
    assert_eq!(resp_b["id"], 102);

    let da = &resp_a["result"]["structuredContent"]["data"];
    let db = &resp_b["result"]["structuredContent"]["data"];
    assert_eq!(da["id"], ask_a);
    assert_eq!(da["reply"]["body"], "ANSWER_ONLY_FOR_CONV_A");
    assert_eq!(db["id"], ask_b);
    assert_eq!(db["reply"]["body"], "ANSWER_ONLY_FOR_CONV_B");

    let conv_a = da["from"]["conversation_id"].as_str().unwrap().to_string();
    let conv_b = db["from"]["conversation_id"].as_str().unwrap().to_string();
    assert!(conv_a.starts_with("v_"));
    assert!(conv_b.starts_with("v_"));
    assert_ne!(
        conv_a, conv_b,
        "conv A and conv B must have distinct scoped IDs"
    );
    assert!(!conv_a.contains(thread_a));
    assert!(!conv_b.contains(thread_b));

    // Part 2: A -> B -> A alternation & zero per-call caching!
    // Sending another ask from thread_a MUST reuse exact `conv_a`.
    let ask_a2 = mcp.call_tool(
        103,
        "ask_agent",
        json!({
            "to": "herdr/alpha/web@w1:p1",
            "subject": "Conv A follow-up",
            "body": "NONCE_CONCURRENT_A2_17",
            "wait_seconds": 0
        }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": thread_a } })),
    );
    assert_eq!(ask_a2["result"]["isError"], json!(false));
    assert_eq!(
        ask_a2["result"]["structuredContent"]["data"]["from"]["conversation_id"],
        conv_a
    );

    // Sending a call with generic unverified `_meta` (no `x-codex-turn-metadata`) MUST NOT reuse
    // cached `conv_a` or `conv_b`, AND MUST NOT trust generic `_meta.{conversation_id,session_id,thread_id}`.
    let ask_spoofed_meta = mcp.call_tool(
        104,
        "ask_agent",
        json!({
            "to": "herdr/alpha/web@w1:p1",
            "subject": "Spoofed generic meta",
            "body": "NONCE_SPOOFED_META_17",
            "wait_seconds": 0
        }),
        Some(json!({
            "conversation_id": thread_a,
            "session_id": thread_a,
            "thread_id": thread_a
        })),
    );
    assert_eq!(ask_spoofed_meta["result"]["isError"], json!(false));
    let conv_fallback_1 =
        ask_spoofed_meta["result"]["structuredContent"]["data"]["from"]["conversation_id"]
            .as_str()
            .unwrap()
            .to_string();
    assert!(conv_fallback_1.starts_with("v_"));
    assert_ne!(
        conv_fallback_1, conv_a,
        "generic _meta must never impersonate verified conv A or inherit cached thread"
    );
    assert_ne!(conv_fallback_1, conv_b);

    // Missing `_meta` on the same MCP connection produces the same connection-local fallback ID,
    // proving deterministic connection-local attribution without leaking `CODEX_THREAD_ID`.
    let ask_no_meta = mcp.call_tool(
        105,
        "ask_agent",
        json!({
            "to": "herdr/alpha/web@w1:p1",
            "subject": "Missing meta",
            "body": "NONCE_NO_META_17",
            "wait_seconds": 0
        }),
        None,
    );
    assert_eq!(ask_no_meta["result"]["isError"], json!(false));
    assert_eq!(
        ask_no_meta["result"]["structuredContent"]["data"]["from"]["conversation_id"],
        conv_fallback_1
    );

    // Re-query both ask_a and ask_b independently: each retains its owning conversation ID.
    let get_a = mcp.call_tool(
        106,
        "get_result",
        json!({ "id": ask_a }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": thread_a } })),
    );
    let get_b = mcp.call_tool(
        107,
        "get_result",
        json!({ "id": ask_b }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": thread_b } })),
    );
    assert_eq!(
        get_a["result"]["structuredContent"]["data"]["reply"]["body"],
        "ANSWER_ONLY_FOR_CONV_A"
    );
    assert_eq!(
        get_a["result"]["structuredContent"]["data"]["from"]["conversation_id"],
        conv_a
    );
    assert_eq!(
        get_b["result"]["structuredContent"]["data"]["reply"]["body"],
        "ANSWER_ONLY_FOR_CONV_B"
    );
    assert_eq!(
        get_b["result"]["structuredContent"]["data"]["from"]["conversation_id"],
        conv_b
    );

    // Non-owner ordinary terminal agent MUST NOT snoop Codex Desktop's ask result.
    let snoop = sb.run_cmd(
        &["result", &ask_a, "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("HERDR_SOCKET_PATH", hosts.herdr_alpha_socket.as_str()),
        ],
        None,
    );
    assert!(
        !snoop.status.success(),
        "unrelated agent must not read Codex Desktop ask"
    );
    let snoop_stderr = String::from_utf8_lossy(&snoop.stderr);
    assert!(
        snoop_stderr.contains("not_authorized"),
        "expected not_authorized for snooping attempt, got: {snoop_stderr}"
    );

    // Part 3: Two separate concurrent Codex Desktop MCP connections — cancelling waiter 1
    // MUST NOT disturb waiter 2, and waiter 1's late answer remains retrievable by ask ID.
    let mut mcp_conn_2 = sb.spawn_manage_mcp(CODEX_CLIENT_ID, &[]);
    mcp_conn_2.initialize();
    mcp_conn_2.send_initialized();

    let nonce_c1 = "NONCE_CONN1_CANCEL_17";
    let nonce_c2 = "NONCE_CONN2_SURVIVE_17";
    mcp.send_tool_call(
        201,
        "ask_agent",
        json!({
            "to": "herdr/beta/qa@w1:p3",
            "subject": "Conn 1 cancelled waiter",
            "body": format!("Cancel test {nonce_c1}"),
            "wait_seconds": 15
        }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": "codex-conn1-thread" } })),
    );
    mcp_conn_2.send_tool_call(
        202,
        "ask_agent",
        json!({
            "to": "hc/app/ops@t1",
            "subject": "Conn 2 surviving waiter",
            "body": format!("Survive test {nonce_c2}"),
            "wait_seconds": 15
        }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": "codex-conn2-thread" } })),
    );
    assert!(
        sb.wait_for_waiters(2, Duration::from_secs(5)),
        "expected 2 concurrent waiters across 2 Codex Desktop connections"
    );

    let ask_c1 = extract_ask_id_for_nonce(&sb, nonce_c1);
    let ask_c2 = extract_ask_id_for_nonce(&sb, nonce_c2);

    // Kill connection 1 (cancelling its waiter).
    mcp.kill();
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(5)),
        "cancelling connection 1 should drop waiter count to 1"
    );

    // Reply to connection 2 -> connection 2 receives its answer cleanly.
    assert!(
        sb.run_cmd(
            &["reply", &ask_c2],
            &[("HC_TERMINAL_ID", "t1")],
            Some("CONN2_SURVIVED_ANSWER"),
        )
        .status
        .success()
    );
    let c2_resp = mcp_conn_2.recv();
    assert_eq!(c2_resp["id"], 202);
    assert_eq!(
        c2_resp["result"]["structuredContent"]["data"]["reply"]["body"],
        "CONN2_SURVIVED_ANSWER"
    );

    // Late reply for cancelled connection 1 -> still durable and retrievable by ask ID!
    assert!(
        sb.run_cmd(
            &["reply", &ask_c1],
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p3"),
                ("HERDR_SOCKET_PATH", hosts.herdr_beta_socket.as_str()),
            ],
            Some("CONN1_LATE_ANSWER"),
        )
        .status
        .success()
    );
    let recovered = mcp_conn_2.call_tool(203, "get_result", json!({ "id": ask_c1 }), None);
    assert_eq!(recovered["result"]["isError"], json!(false));
    assert_eq!(
        recovered["result"]["structuredContent"]["data"]["reply"]["body"],
        "CONN1_LATE_ANSWER"
    );

    mcp_conn_2.close_and_wait();
}

#[test]
fn codex_desktop_rejects_shared_cli_unsigned_bundled_codex_and_spoofed_products() {
    let sb = DesktopSandbox::new();
    let _hosts = sb.seed_two_host_roster();
    sb.approve_cli_auth();
    sb.clear_mock_chains();

    // 1. Pairing rejects wrong bundle ID (e.g., ChatGPT Work / wrong OpenAI app), wrong Team ID,
    //    and unsigned/ad-hoc bundles.
    let wrong_bundle = sb.create_mock_app(
        "ChatGPTWork",
        "com.openai.chatgpt-work",
        CODEX_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let out_wrong_bundle = sb.pair_desktop(CODEX_CLIENT_ID, &wrong_bundle);
    assert!(
        !out_wrong_bundle.status.success(),
        "pairing must reject wrong bundle ID even with OpenAI Team ID"
    );

    let wrong_team = sb.create_mock_app(
        "FakeChatGPT",
        CODEX_BUNDLE_ID,
        "FOREIGN123",
        SigningPolicy::AppleGenericDeveloperId,
    );
    let out_wrong_team = sb.pair_desktop(CODEX_CLIENT_ID, &wrong_team);
    assert!(
        !out_wrong_team.status.success(),
        "pairing must reject wrong Team ID"
    );

    let adhoc_app = sb.create_mock_app(
        "AdhocChatGPT",
        CODEX_BUNDLE_ID,
        CODEX_TEAM_ID,
        SigningPolicy::Adhoc,
    );
    let out_adhoc = sb.pair_desktop(CODEX_CLIENT_ID, &adhoc_app);
    assert!(
        !out_adhoc.status.success(),
        "pairing must reject ad-hoc signature"
    );

    // Pair the legitimate ChatGPT.app now.
    let app = pair_codex_desktop(&sb);

    // 2. External `codex` CLI reading the shared `~/.codex/config.toml` MUST get `[]` and `auth_denied`.
    let external_codex_chain = VerifiedChain {
        paired_app_path: app.clone(),
        paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
        paired_team_id: CODEX_TEAM_ID.to_string(),
        peer: mock_process_node(
            3000,
            2000,
            3_000_000,
            fs::canonicalize(sb.patmat_bin()).unwrap_or_else(|_| sb.patmat_bin()),
            false,
            mock_signed_sig("patmat-rs", "", SigningPolicy::Adhoc, false),
        ),
        intermediates: vec![mock_process_node(
            2000,
            1000,
            2_000_000,
            std::path::PathBuf::from(
                "/opt/homebrew/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex",
            ),
            false,
            mock_signed_sig(
                "codex",
                CODEX_TEAM_ID,
                SigningPolicy::AppleGenericDeveloperId,
                false,
            ),
        )],
        anchor: None,
        truncated: true,
    };

    // 3. Unsigned bundled `Contents/Resources/codex-cli/bin/codex` MUST get `[]` and `auth_denied`.
    let unsigned_bundled_codex = mock_helper_launch_chain(
        &app,
        CODEX_BUNDLE_ID,
        CODEX_TEAM_ID,
        vec![mock_process_node(
            2001,
            1000,
            2_000_000,
            app.join("Contents/Resources/codex-cli/bin/codex"),
            true,
            mock_unsigned_sig(),
        )],
        &sb.patmat_bin(),
    );

    // 4. Signed bundled `Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex`
    //    (same Team ID + inside bundle) MUST STILL get `[]` and `auth_denied`.
    let signed_bundled_codex = mock_helper_launch_chain(
        &app,
        CODEX_BUNDLE_ID,
        CODEX_TEAM_ID,
        vec![mock_process_node(
            2002,
            1000,
            2_000_000,
            app.join("Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"),
            true,
            mock_signed_sig(
                "codex",
                CODEX_TEAM_ID,
                SigningPolicy::AppleGenericDeveloperId,
                false,
            ),
        )],
        &sb.patmat_bin(),
    );

    // 5. Unallowlisted helper inside bundle (e.g., `Codex (Renderer).app`) MUST get `[]` and `auth_denied`.
    let unallowlisted_renderer = mock_helper_launch_chain(
        &app,
        CODEX_BUNDLE_ID,
        CODEX_TEAM_ID,
        vec![mock_process_node(
            2003,
            1000,
            2_000_000,
            app.join("Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Renderer).app/Contents/MacOS/Codex (Renderer)"),
            true,
            mock_signed_sig(
                "com.openai.codex.helper.renderer",
                CODEX_TEAM_ID,
                SigningPolicy::AppleGenericDeveloperId,
                false,
            ),
        )],
        &sb.patmat_bin(),
    );

    for (label, bad_chain) in [
        ("external_codex_cli", external_codex_chain),
        ("unsigned_bundled_codex_cli", unsigned_bundled_codex),
        ("signed_bundled_codex_cli", signed_bundled_codex),
        ("unallowlisted_renderer_helper", unallowlisted_renderer),
    ] {
        sb.set_mock_chain(CODEX_CLIENT_ID, &bad_chain);
        let mut bad_mcp = sb.spawn_manage_mcp(CODEX_CLIENT_ID, &[]);
        bad_mcp.initialize();
        bad_mcp.send_initialized();

        let tools = bad_mcp.tools_list(2);
        assert!(
            tool_names(&tools).is_empty(),
            "{label}: tools/list must be empty, got {tools}"
        );

        let ask = bad_mcp.call_tool(
            3,
            "ask_agent",
            json!({
                "to": "herdr/alpha/db@w1:p2",
                "subject": "Escalation probe",
                "body": format!("MUST_NOT_DELIVER_{label}"),
                "wait_seconds": 0
            }),
            None,
        );
        assert_eq!(
            ask["result"]["isError"],
            json!(true),
            "{label}: ask_agent must fail closed"
        );
        assert_eq!(
            ask["result"]["structuredContent"]["error"]["code"],
            json!("auth_denied"),
            "{label}: expected auth_denied, got {ask}"
        );

        let list = bad_mcp.call_tool(4, "list_agents", json!({}), None);
        assert_eq!(list["result"]["isError"], json!(true));
        assert_eq!(
            list["result"]["structuredContent"]["error"]["code"],
            json!("auth_denied")
        );

        bad_mcp.close_and_wait();
    }

    assert!(
        sb.deliveries().is_empty(),
        "rejected launchers must cause ZERO host deliveries"
    );

    // 6. Ordinary `patmat mcp` (no `--manage`) outside Herdr must expose ZERO tools even with
    //    ambient `PATMAT_MANAGE=1` and `CODEX_THREAD_ID`.
    let mut ordinary = sb.spawn_ordinary_mcp(&[
        ("PATMAT_MANAGE", "1"),
        ("CODEX_THREAD_ID", "codex-cli-ambient-thread"),
    ]);
    ordinary.initialize();
    ordinary.send_initialized();
    let ord_tools = ordinary.tools_list(2);
    assert!(
        tool_names(&ord_tools).is_empty(),
        "ordinary MCP outside Herdr must hide all tools"
    );
    ordinary.close_and_wait();
}

#[test]
fn codex_desktop_disconnect_reconnect_and_live_revocation_fail_closed() {
    let sb = DesktopSandbox::new();
    let hosts = sb.seed_two_host_roster();
    let app = pair_codex_desktop(&sb);

    // 1. Connect session #1, send ask with wait_seconds=15, then disconnect BEFORE reply arrives.
    let mut mcp1 = sb.spawn_manage_mcp(CODEX_CLIENT_ID, &[]);
    mcp1.initialize();
    mcp1.send_initialized();
    assert_eq!(
        tool_names(&mcp1.tools_list(2)),
        vec!["list_agents", "ask_agent", "get_result"]
    );

    let nonce_1 = "CODEX_DISCONNECT_RECONNECT_17";
    let thread_id = "codex-thread-reconnect-17";
    mcp1.send_tool_call(
        10,
        "ask_agent",
        json!({
            "to": "herdr/alpha/db@w1:p2",
            "subject": "Disconnect before reply",
            "body": format!("Marker {nonce_1}"),
            "wait_seconds": 15
        }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": thread_id } })),
    );
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(5)),
        "expected 1 waiter while mcp1 is connected"
    );

    let conns_before = sb.connections_json();
    let codex_entry = conns_before["data"]["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == CODEX_CLIENT_ID)
        .expect("codex-desktop listed in connections");
    assert_eq!(codex_entry["active_connections"], 1);

    let ask_id_1 = extract_ask_id_for_nonce(&sb, nonce_1);

    // Disconnect session #1 abruptly while waiting.
    mcp1.kill();
    assert!(
        sb.wait_for_waiters(0, Duration::from_secs(5)),
        "disconnecting mcp1 must release waiter slot"
    );

    let conns_after_drop = sb.connections_json();
    let codex_dropped = conns_after_drop["data"]["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == CODEX_CLIENT_ID)
        .unwrap();
    assert_eq!(codex_dropped["active_connections"], 0);

    // Target submits late reply after Codex Desktop disconnected.
    assert!(
        sb.run_cmd(
            &["reply", &ask_id_1],
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p2"),
                ("HERDR_SOCKET_PATH", hosts.herdr_alpha_socket.as_str()),
            ],
            Some("LATE_REPLY_AFTER_DISCONNECT"),
        )
        .status
        .success()
    );

    // 2. Reconnect session #2 while authorized -> re-query by original ask ID succeeds!
    let mut mcp2 = sb.spawn_manage_mcp(CODEX_CLIENT_ID, &[]);
    mcp2.initialize();
    mcp2.send_initialized();
    let rq = mcp2.call_tool(
        20,
        "get_result",
        json!({ "id": ask_id_1 }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": thread_id } })),
    );
    assert_eq!(rq["result"]["isError"], json!(false));
    let rq_data = &rq["result"]["structuredContent"]["data"];
    assert_eq!(rq_data["id"], ask_id_1);
    assert_eq!(rq_data["reply"]["body"], "LATE_REPLY_AFTER_DISCONNECT");
    assert_eq!(rq_data["from"]["id"], "mgr:codex-desktop");

    // 3. Open a pending ask on mcp2, then revoke `codex-desktop` live!
    mcp2.send_tool_call(
        21,
        "ask_agent",
        json!({
            "to": "herdr/beta/db@w1:p2",
            "subject": "Interrupted by revoke",
            "body": "CODEX_REVOKE_LIVE_17",
            "wait_seconds": 15
        }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": thread_id } })),
    );
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(5)),
        "expected active waiter before revocation"
    );

    let revoke_out = sb.revoke_desktop(CODEX_CLIENT_ID);
    assert!(
        revoke_out.status.success(),
        "manage revoke failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );
    assert!(
        !sb.state_dir()
            .join("credentials/codex-desktop.token")
            .exists(),
        "manage revoke must remove private credential file"
    );

    // Active waiter MUST unblock immediately with credential_revoked!
    let revoked_resp = mcp2.recv();
    assert_eq!(revoked_resp["id"], 21);
    assert_eq!(revoked_resp["result"]["isError"], json!(true));
    assert_eq!(
        revoked_resp["result"]["structuredContent"]["error"]["code"],
        json!("credential_revoked")
    );

    // Already-open mcp2 now sees `[]` on `tools/list` and fails closed on `get_result`.
    let tools_after_revoke = mcp2.tools_list(22);
    assert!(
        tool_names(&tools_after_revoke).is_empty(),
        "revoked connection must return empty tools/list immediately"
    );
    let get_after_revoke = mcp2.call_tool(23, "get_result", json!({ "id": ask_id_1 }), None);
    assert_eq!(get_after_revoke["result"]["isError"], json!(true));
    let err_code = get_after_revoke["result"]["structuredContent"]["error"]["code"]
        .as_str()
        .unwrap_or("");
    assert!(
        err_code == "auth_denied" || err_code == "credential_revoked",
        "expected auth_denied or credential_revoked after revoke, got {get_after_revoke}"
    );
    mcp2.close_and_wait();

    // Brand-new MCP process after revocation ALSO fails closed.
    let mut mcp3 = sb.spawn_manage_mcp(CODEX_CLIENT_ID, &[]);
    mcp3.initialize();
    mcp3.send_initialized();
    assert!(tool_names(&mcp3.tools_list(30)).is_empty());
    let get_new_revoked = mcp3.call_tool(31, "get_result", json!({ "id": ask_id_1 }), None);
    assert_eq!(get_new_revoked["result"]["isError"], json!(true));
    mcp3.close_and_wait();

    // 4. Re-pairing restores authorized access while historical ask record remains intact.
    let repair_out = sb.pair_desktop(CODEX_CLIENT_ID, &app);
    assert!(repair_out.status.success());
    let mut mcp4 = sb.spawn_manage_mcp(CODEX_CLIENT_ID, &[]);
    mcp4.initialize();
    mcp4.send_initialized();
    let get_after_repair = mcp4.call_tool(40, "get_result", json!({ "id": ask_id_1 }), None);
    assert_eq!(get_after_repair["result"]["isError"], json!(false));
    assert_eq!(
        get_after_repair["result"]["structuredContent"]["data"]["reply"]["body"],
        "LATE_REPLY_AFTER_DISCONNECT"
    );
    mcp4.close_and_wait();
}

#[test]
fn codex_desktop_temp_home_toml_registration_symlink_and_conflict_handling() {
    let sb = DesktopSandbox::new();
    let exe = sb.home_dir().join(".local/bin/patmat");
    let plan = PROFILE.registration(&exe);
    validate_registration_plan(&plan).expect("valid registration plan");
    assert_eq!(plan.format, RegistrationFormat::TomlMcpServers);
    assert_eq!(
        plan.isolation,
        ConfigIsolation::SharedWithCli {
            shared_config_path: "~/.codex/config.toml".to_string(),
            shared_cli_name: "codex".to_string(),
            safe_to_suggest_shared_write: false,
        }
    );

    // Simulate a symlinked `~/.codex/config.toml` inside the isolated temp HOME (never real HOME).
    let codex_dir = sb.home_dir().join(".codex");
    let dotfile_store = sb.home_dir().join("dotfiles");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::create_dir_all(&dotfile_store).unwrap();

    let real_target = dotfile_store.join("codex-config.toml");
    let config_link = codex_dir.join("config.toml");
    let original_toml = r#"# Shared Codex config (symlinked)
model = "gpt-5"

[mcp_servers.patmat]
command = "/Users/example/.local/bin/patmat"
args = ["mcp"]
env_vars = ["HERDR_ENV", "HERDR_PANE_ID", "HERDR_SOCKET_PATH", "HC_TERMINAL_ID", "HC_TERMINAL_SOCKET", "HC_SCOPE"]

[mcp_servers.computer-use]
command = "/usr/local/bin/cua"
args = []
"#;
    fs::write(&real_target, original_toml).unwrap();
    symlink(&real_target, &config_link).unwrap();

    let read_before = fs::read_to_string(&config_link).unwrap();
    let merged = merge_codex_toml_management_entry(&read_before, &exe).unwrap();

    // Writing through the resolved symlink target keeps the symlink itself intact.
    let resolved = fs::canonicalize(&config_link).unwrap();
    fs::write(&resolved, &merged).unwrap();
    assert!(
        fs::symlink_metadata(&config_link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "~/.codex/config.toml symlink must be preserved"
    );

    let after_merge = fs::read_to_string(&config_link).unwrap();
    assert!(after_merge.contains("[mcp_servers.patmat]\ncommand = \"/Users/example/.local/bin/patmat\"\nargs = [\"mcp\"]\nenv_vars = ["));
    assert!(after_merge.contains("[mcp_servers.computer-use]"));
    assert!(after_merge.contains("[mcp_servers.patmat-manage]"));
    assert!(after_merge.contains(&format!("command = \"{}\"", exe.display())));
    assert!(
        after_merge.contains("args = [\"mcp\", \"--manage\", \"--client\", \"codex-desktop\"]")
    );

    // Zero credentials or host env_vars inside `[mcp_servers.patmat-manage]`.
    let manage_section = after_merge
        .split("[mcp_servers.patmat-manage]")
        .nth(1)
        .expect("patmat-manage section");
    assert!(!manage_section.contains("env_vars"));
    assert!(!manage_section.to_ascii_lowercase().contains("token"));
    assert!(!manage_section.to_ascii_lowercase().contains("credential"));
    assert!(!manage_section.to_ascii_lowercase().contains("secret"));

    // Removal restores ordinary-only config while preserving symlink and unrelated entries.
    let removed = remove_codex_toml_management_entry(&after_merge).unwrap();
    fs::write(&resolved, &removed).unwrap();
    assert!(
        fs::symlink_metadata(&config_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let after_remove = fs::read_to_string(&config_link).unwrap();
    assert!(!after_remove.contains("patmat-manage"));
    assert!(after_remove.contains("[mcp_servers.patmat]"));
    assert!(after_remove.contains("[mcp_servers.computer-use]"));
}
