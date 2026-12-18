#![cfg(feature = "test-support")]

//! Isolated end-to-end integration tests for Issue #19 (`claude-desktop` / Claude Desktop).
//!
//! Runs the real compiled `patmat-rs mcp --manage --client claude-desktop` against an isolated
//! daemon, temp `HOME`, and mock `herdr` + `hc` hosts, exercising the full production
//! `evaluate_origin_with_invariants` + `ClaudeDesktopProfile::evaluate_origin` pipeline via
//! `test_origin_policy.json`'s `chains` map (NEVER bypassing provenance with `allowed_clients`).

#[path = "common/desktop.rs"]
mod desktop_common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use desktop_common::{
    DesktopSandbox, assert_f4_wrong_peers_rejected, mock_direct_launch_chain,
    mock_helper_launch_chain, mock_process_node, mock_process_node_with_role, mock_signed_sig,
    mock_unsigned_sig, parse_json_registration_snippet,
};
use patmat::desktop::claude::{
    CLAUDE_DESKTOP_VERIFIED_CHAIN_ROLE, CLIENT_ID, DEFAULT_CONFIG_PATH,
    DISCLAIMER_HELPER_RELATIVE_PATH, DISCLAIMER_HELPER_ROLE, DISCLAIMER_HELPER_SIGNING_ID,
    EXPECTED_BUNDLE_ID, EXPECTED_SIGNING_ID, EXPECTED_TEAM_ID, LAUNCH_CHAIN_POLICY_VERSION,
};
use patmat::desktop::{
    ConfigIsolation, PeerArgvContext, ProcessArgvRole, RegistrationFormat, SigningPolicy,
    VerifiedChain, classify_process_argv, classify_process_argv_with_peer,
    merge_json_mcp_server_entry, profile_for_client, remove_json_mcp_server_entry,
    validate_registration_plan,
};
use serde_json::{Value, json};

fn claude_disclaimer_v2_chain(claude_app: &Path, patmat_bin: &Path) -> VerifiedChain {
    let disclaimer_exe = claude_app.join(DISCLAIMER_HELPER_RELATIVE_PATH);
    let peer_exe = fs::canonicalize(patmat_bin).unwrap_or_else(|_| patmat_bin.to_path_buf());
    let peer_ctx = PeerArgvContext {
        canonical_peer_executable: &peer_exe,
        trusted_patmat_executable: &peer_exe,
    };
    let disclaimer_str = disclaimer_exe.to_string_lossy().into_owned();
    let peer_str = peer_exe.to_string_lossy().into_owned();
    let role = classify_process_argv_with_peer(
        &disclaimer_exe,
        &[
            &disclaimer_str,
            "--pgroup",
            "--",
            &peer_str,
            "mcp",
            "--manage",
            "--client",
            CLIENT_ID,
        ],
        Some(&peer_ctx),
        |p| Some(p.to_path_buf()),
    );
    assert_eq!(role, Some(ProcessArgvRole::ClaudeDisclaimerMcp));

    // Bare Mach-O `Contents/Helpers/disclaimer` carries `bundle_id = None` (never aliased).
    let sig = mock_signed_sig(
        DISCLAIMER_HELPER_SIGNING_ID,
        EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
        false,
    );
    assert_eq!(sig.bundle_id, None);
    let helper = mock_process_node_with_role(0, 0, 0, disclaimer_exe, true, sig, role);
    mock_helper_launch_chain(
        claude_app,
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        vec![helper],
        patmat_bin,
    )
}

fn pair_valid_claude_desktop(sb: &DesktopSandbox) -> (PathBuf, VerifiedChain) {
    let claude_app = sb.create_mock_app(
        "Claude",
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let disclaimer_chain = claude_disclaimer_v2_chain(&claude_app, &sb.patmat_bin());
    sb.set_mock_chain(CLIENT_ID, &disclaimer_chain);

    let pair_out = sb.pair_desktop(CLIENT_ID, &claude_app);
    assert!(
        pair_out.status.success(),
        "claude-desktop pair failed: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );
    let pair_doc: Value = serde_json::from_slice(&pair_out.stdout).expect("parse pair json");
    assert_eq!(pair_doc["ok"], true);
    assert_eq!(pair_doc["data"]["client_id"], CLIENT_ID);
    let designated_req = pair_doc["data"]["origin_requirement"]
        .as_str()
        .expect("origin_requirement string");
    assert!(designated_req.contains(EXPECTED_SIGNING_ID));
    assert!(designated_req.contains(EXPECTED_TEAM_ID));
    {
        let store = patmat_store::Store::open(sb.state_dir(), 0).expect("open daemon store");
        let rec = store
            .get_management_client(CLIENT_ID)
            .expect("query management_client")
            .expect("claude-desktop record");
        let stored_origin: Value =
            serde_json::from_str(&rec.origin_requirement).expect("parse stored v2 origin json");
        assert_eq!(stored_origin["version"], 2);
        assert_eq!(stored_origin["bundle_id"], EXPECTED_BUNDLE_ID);
        assert_eq!(stored_origin["signing_id"], EXPECTED_SIGNING_ID);
        assert_eq!(stored_origin["team_id"], EXPECTED_TEAM_ID);
        assert_eq!(
            stored_origin["allowed_launch_chain"]["policy_version"],
            LAUNCH_CHAIN_POLICY_VERSION
        );
        assert_eq!(
            stored_origin["allowed_launch_chain"]["allow_direct_launch"],
            false
        );
        assert_eq!(
            stored_origin["allowed_launch_chain"]["allowed_helpers"],
            json!([])
        );
        let chains = stored_origin["allowed_launch_chain"]["allowed_chains"]
            .as_array()
            .expect("allowed_chains array");
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0]["role"], CLAUDE_DESKTOP_VERIFIED_CHAIN_ROLE);
        assert_eq!(chains[0]["hops"].as_array().unwrap().len(), 1);
        assert_eq!(chains[0]["hops"][0]["role"], DISCLAIMER_HELPER_ROLE);
        assert_eq!(
            chains[0]["hops"][0]["signing_id"],
            DISCLAIMER_HELPER_SIGNING_ID
        );
        assert!(chains[0]["hops"][0].get("bundle_id").is_none());
        assert_eq!(
            chains[0]["hops"][0]["required_argv_role"],
            "claude_disclaimer_mcp"
        );
    }
    let snippet = pair_doc["data"]["registration_snippet"]
        .as_str()
        .expect("registration_snippet");
    assert!(snippet.contains("patmat-manage"));
    assert!(snippet.contains(CLIENT_ID));
    let cred_path = PathBuf::from(
        pair_doc["data"]["credential_path"]
            .as_str()
            .expect("credential_path"),
    );
    assert!(cred_path.exists(), "0600 credential file must be created");
    assert_eq!(
        fs::metadata(&cred_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let token = fs::read_to_string(&cred_path)
        .expect("read token")
        .trim()
        .to_string();
    assert_eq!(token.len(), 64);
    assert!(
        !String::from_utf8_lossy(&pair_out.stdout).contains(&token),
        "pair stdout must never contain credential material"
    );
    assert!(
        !String::from_utf8_lossy(&pair_out.stderr).contains(&token),
        "pair stderr must never contain credential material"
    );
    assert!(
        !snippet.contains(&token),
        "registration snippet must never contain credential material"
    );
    (claude_app, disclaimer_chain)
}

#[test]
fn claude_desktop_cross_session_ask_disconnect_late_reply_and_reconnect_recovery() {
    let sb = DesktopSandbox::new();
    let hosts = sb.seed_two_host_roster();
    sb.approve_cli_auth();

    // 0. Before pairing, unauthenticated `claude-desktop` MUST expose `[]` and deny every tool
    //    without triggering any host delivery or automatic pairing.
    {
        let mut unauth = sb.spawn_manage_mcp(CLIENT_ID, &[]);
        unauth.initialize();
        unauth.send_initialized();
        assert_eq!(unauth.tools_list(1)["result"]["tools"], json!([]));
        let denied = unauth.call_tool(
            2,
            "ask_agent",
            json!({ "to": "herdr/beta/qa@w1:p3", "body": "unpaired attempt" }),
            None,
        );
        assert_eq!(denied["result"]["isError"], true);
        assert_eq!(
            denied["result"]["structuredContent"]["error"]["code"],
            "auth_denied"
        );
        unauth.close_and_wait();
        assert!(
            sb.deliveries().is_empty(),
            "unpaired desktop must not deliver"
        );
    }

    let (_claude_app, _direct_chain) = pair_valid_claude_desktop(&sb);

    let cred_path = sb
        .state_dir()
        .join("credentials")
        .join(format!("{CLIENT_ID}.token"));
    let token = fs::read_to_string(&cred_path)
        .expect("read token")
        .trim()
        .to_string();
    let mcp_log = sb.state_dir().join("claude-desktop-mcp.log");
    let mcp_log_str = mcp_log.to_string_lossy().into_owned();

    let herdr_ask_id: String;
    let hc_ask_id: String;
    let orig_conn_id: String;
    let orig_conv_id: String;

    {
        let mut mcp = sb.spawn_manage_mcp(CLIENT_ID, &[("PATMAT_MCP_LOG", mcp_log_str.as_str())]);
        let init = mcp.initialize();
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
        mcp.send_initialized();

        // 1. tools/list returns strictly the 3 Phase 1 management tools.
        let tools_resp = mcp.tools_list(2);
        let tools = tools_resp["result"]["tools"]
            .as_array()
            .expect("tools array");
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert_eq!(names, vec!["list_agents", "ask_agent", "get_result"]);

        // 2. list_agents discovers cross-session targets across both herdr and hc, including
        //    duplicate `db@w1:p2` targets disambiguated by session.
        let roster_resp = mcp.call_tool(3, "list_agents", json!({}), None);
        assert_eq!(roster_resp["result"]["isError"], false);
        let agents = roster_resp["result"]["structuredContent"]["data"]["agents"]
            .as_array()
            .expect("agents array");
        assert!(
            agents.len() >= 5,
            "expected >= 5 cross-session agents across herdr/alpha, herdr/beta, hc/app; got {}",
            agents.len()
        );
        let targets: Vec<String> = agents
            .iter()
            .filter_map(|a| a["address"].as_str().map(str::to_string))
            .collect();
        assert!(
            targets.iter().any(|t| t == "herdr/alpha/db@w1:p2"),
            "missing herdr/alpha/db@w1:p2 in {targets:?}"
        );
        assert!(
            targets.iter().any(|t| t == "herdr/beta/db@w1:p2"),
            "missing herdr/beta/db@w1:p2 in {targets:?}"
        );
        assert!(
            targets.iter().any(|t| t == "herdr/beta/qa@w1:p3"),
            "missing herdr/beta/qa@w1:p3 in {targets:?}"
        );
        assert!(
            targets.iter().any(|t| t == "hc/app/ops@t1"),
            "missing hc/app/ops@t1 in {targets:?}"
        );

        // Confirm `manage connections` sees active_connections == 1 while connected.
        let conns_open = sb.connections_json();
        let entry = conns_open["data"]["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["client_id"] == CLIENT_ID)
            .expect("claude-desktop connection record");
        assert_eq!(entry["active_connections"], 1);

        // 3. Ask both a `herdr` target and an `hc` target with unique nonces.
        let ask_herdr = mcp.call_tool(
            4,
            "ask_agent",
            json!({
                "to": "herdr/beta/qa@w1:p3",
                "subject": "Claude Desktop herdr disconnect test",
                "body": "CLAUDE-DESK-NONCE-HERDR-19 SECRET_CLAUDE_BODY_19 confirm release check"
            }),
            None,
        );
        assert_eq!(ask_herdr["result"]["isError"], false);
        let hdata = &ask_herdr["result"]["structuredContent"]["data"];
        herdr_ask_id = hdata["id"].as_str().unwrap().to_string();
        orig_conn_id = hdata["from"]["connection_id"].as_str().unwrap().to_string();
        orig_conv_id = hdata["from"]["conversation_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(hdata["from"]["type"], "management");
        assert_eq!(hdata["from"]["id"], "mgr:claude-desktop");
        assert!(hdata["from"]["pane_id"].is_null());
        assert!(hdata["from"]["session_id"].is_null());
        assert!(orig_conn_id.starts_with("c_"));
        assert!(orig_conv_id.starts_with("v_"));

        let ask_hc = mcp.call_tool(
            5,
            "ask_agent",
            json!({
                "to": "hc/app/ops@t1",
                "subject": "Claude Desktop hc disconnect test",
                "body": "CLAUDE-DESK-NONCE-HC-19 confirm hc health"
            }),
            None,
        );
        assert_eq!(ask_hc["result"]["isError"], false);
        let hcdata = &ask_hc["result"]["structuredContent"]["data"];
        hc_ask_id = hcdata["id"].as_str().unwrap().to_string();
        assert_eq!(hcdata["from"]["type"], "management");
        assert_eq!(hcdata["from"]["id"], "mgr:claude-desktop");
        assert!(hcdata["from"]["pane_id"].is_null());
        assert_eq!(hcdata["from"]["connection_id"], orig_conn_id);
        assert_eq!(hcdata["from"]["conversation_id"], orig_conv_id);

        // Verify both deliveries reached the right hosts with unique nonces & management sender.
        let deliveries = sb.deliveries();
        assert_eq!(deliveries.len(), 2);
        assert!(deliveries.iter().any(|d| {
            d["host"] == "herdr"
                && d["pane"] == "w1:p3"
                && d["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("CLAUDE-DESK-NONCE-HERDR-19")
                && d["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("from=mgr:claude-desktop#")
        }));
        assert!(deliveries.iter().any(|d| {
            d["host"] == "hc"
                && d["pane"] == "t1"
                && d["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("CLAUDE-DESK-NONCE-HC-19")
                && d["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("from=mgr:claude-desktop#")
        }));

        // 4. Start a blocking wait on `herdr_ask_id`, then abruptly kill Claude Desktop MCP!
        mcp.send_tool_call(
            6,
            "get_result",
            json!({ "id": herdr_ask_id, "wait_seconds": 30 }),
            None,
        );
        assert!(
            sb.wait_for_waiters(1, Duration::from_secs(3)),
            "expected active waiter while Claude Desktop is waiting"
        );
        mcp.kill();
    }

    // 5. After disconnect, waiter count & active connection count drop to 0.
    assert!(
        sb.wait_for_waiters(0, Duration::from_secs(3)),
        "daemon must release waiter on disconnect"
    );
    let conns_disconnected = sb.connections_json();
    let entry_after = conns_disconnected["data"]["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == CLIENT_ID)
        .expect("claude-desktop record after disconnect");
    assert_eq!(entry_after["active_connections"], 0);

    // 6. Both recipients reply AFTER Claude Desktop disconnected.
    let herdr_reply = sb.run_cmd(
        &["reply", &herdr_ask_id, "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p3"),
            ("HERDR_SOCKET_PATH", hosts.herdr_beta_socket.as_str()),
        ],
        Some("LATE-REPLY-HERDR-19: all smoke suites green"),
    );
    assert!(
        herdr_reply.status.success(),
        "herdr reply failed: {}",
        String::from_utf8_lossy(&herdr_reply.stderr)
    );

    let hc_reply = sb.run_cmd(
        &["reply", &hc_ask_id, "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
        Some("LATE-REPLY-HC-19: ops cluster healthy"),
    );
    assert!(
        hc_reply.status.success(),
        "hc reply failed: {}",
        String::from_utf8_lossy(&hc_reply.stderr)
    );

    // 7. Reconnect a fresh Claude Desktop MCP process and retrieve BOTH late answers by original
    //    ask ID, verifying original initiator, connection_id, and conversation_id are preserved!
    let mut mcp2 = sb.spawn_manage_mcp(CLIENT_ID, &[("PATMAT_MCP_LOG", mcp_log_str.as_str())]);
    mcp2.initialize();
    mcp2.send_initialized();

    let h_res = mcp2.call_tool(10, "get_result", json!({ "id": herdr_ask_id }), None);
    assert_eq!(h_res["result"]["isError"], false);
    let h_rdata = &h_res["result"]["structuredContent"]["data"];
    assert_eq!(h_rdata["answer"], "answered");
    assert_eq!(
        h_rdata["reply"]["body"],
        "LATE-REPLY-HERDR-19: all smoke suites green"
    );
    assert_eq!(h_rdata["from"]["type"], "management");
    assert_eq!(h_rdata["from"]["id"], "mgr:claude-desktop");
    assert!(h_rdata["from"]["pane_id"].is_null());
    assert!(h_rdata["from"]["session_id"].is_null());
    assert_eq!(h_rdata["from"]["connection_id"], orig_conn_id);
    assert_eq!(h_rdata["from"]["conversation_id"], orig_conv_id);

    let hc_res = mcp2.call_tool(11, "get_result", json!({ "id": hc_ask_id }), None);
    assert_eq!(hc_res["result"]["isError"], false);
    let hc_rdata = &hc_res["result"]["structuredContent"]["data"];
    assert_eq!(hc_rdata["answer"], "answered");
    assert_eq!(
        hc_rdata["reply"]["body"],
        "LATE-REPLY-HC-19: ops cluster healthy"
    );
    assert_eq!(hc_rdata["from"]["type"], "management");
    assert_eq!(hc_rdata["from"]["id"], "mgr:claude-desktop");
    assert!(hc_rdata["from"]["pane_id"].is_null());
    assert_eq!(hc_rdata["from"]["connection_id"], orig_conn_id);
    assert_eq!(hc_rdata["from"]["conversation_id"], orig_conv_id);

    // Also verify a new ask on `mcp2` gets a brand-new connection_id distinct from `orig_conn_id`,
    // proving the persisted original connection_id on `herdr_ask_id` was not rewritten on read.
    let new_ask = mcp2.call_tool(
        12,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "post-reconnect ping" }),
        None,
    );
    assert_eq!(new_ask["result"]["isError"], false);
    let new_conn_id = new_ask["result"]["structuredContent"]["data"]["from"]["connection_id"]
        .as_str()
        .unwrap();
    assert_ne!(
        new_conn_id, orig_conn_id,
        "reconnected MCP process must have a new connection_id"
    );
    mcp2.close_and_wait();

    // 8. Redaction check: neither desktop credential token nor secret body leaked into MCP log.
    let log_text = fs::read_to_string(&mcp_log).unwrap_or_default();
    assert!(
        !log_text.contains(&token),
        "credential token leaked into PATMAT_MCP_LOG"
    );
    assert!(
        !log_text.contains("SECRET_CLAUDE_BODY_19"),
        "ask body leaked into PATMAT_MCP_LOG"
    );
}

#[test]
fn concurrent_claude_code_never_confuses_sender_identity_or_escalates_with_desktop_creds() {
    let sb = DesktopSandbox::new();
    let hosts = sb.seed_two_host_roster();
    sb.approve_cli_auth();
    let (claude_app, direct_chain) = pair_valid_claude_desktop(&sb);

    // Run Claude Desktop (management MCP) AND an ordinary in-host Claude Code agent
    // (`herdr/alpha/web@w1:p1`, ordinary MCP) simultaneously against the same daemon!
    let mut desktop_mcp = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    desktop_mcp.initialize();
    desktop_mcp.send_initialized();

    let claude_code_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("HERDR_SOCKET_PATH", hosts.herdr_alpha_socket.as_str()),
    ];
    let mut claude_code_mcp = sb.spawn_ordinary_mcp(&claude_code_env);
    claude_code_mcp.initialize();
    claude_code_mcp.send_initialized();

    // Verify ordinary Claude Code MCP exposes ordinary tools (NOT management `list_agents`/`ask_agent`).
    let cc_tools: Vec<String> = claude_code_mcp.tools_list(2)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str().map(str::to_string))
        .collect();
    assert!(cc_tools.iter().any(|t| t == "ask"));
    assert!(!cc_tools.iter().any(|t| t == "ask_agent"));
    assert!(!cc_tools.iter().any(|t| t == "list_agents"));

    // Both ask the SAME recipient (`herdr/alpha/db@w1:p2`) concurrently!
    let desk_ask = desktop_mcp.call_tool(
        3,
        "ask_agent",
        json!({
            "to": "herdr/alpha/db@w1:p2",
            "subject": "From Claude Desktop",
            "body": "DESK-CONCURRENT-NONCE-A check migration lock"
        }),
        None,
    );
    assert_eq!(desk_ask["result"]["isError"], false);
    let desk_data = &desk_ask["result"]["structuredContent"]["data"];
    let desk_ask_id = desk_data["id"].as_str().unwrap().to_string();
    assert_eq!(desk_data["from"]["type"], "management");
    assert_eq!(desk_data["from"]["id"], "mgr:claude-desktop");
    assert!(desk_data["from"]["pane_id"].is_null());
    assert!(desk_data["from"]["session_id"].is_null());

    let cc_ask = claude_code_mcp.call_tool(
        3,
        "ask",
        json!({
            "to": "db@w1:p2",
            "subject": "From Claude Code CLI",
            "body": "CLAUDE-CODE-CONCURRENT-NONCE-B check index stats"
        }),
        None,
    );
    assert_eq!(cc_ask["result"]["isError"], false);
    let cc_data = &cc_ask["result"]["structuredContent"]["data"];
    let cc_ask_id = cc_data["id"].as_str().unwrap().to_string();
    assert_ne!(desk_ask_id, cc_ask_id);
    assert_eq!(cc_data["from"]["pane_id"], "w1:p1");
    assert_ne!(cc_data["from"]["type"], "management");
    assert_ne!(cc_data["from"]["id"], "mgr:claude-desktop");

    // Inspect delivered prompts on `herdr/alpha/db@w1:p2` to prove zero sender confusion.
    let deliveries = sb.deliveries();
    assert_eq!(deliveries.len(), 2);
    let desk_delivery = deliveries
        .iter()
        .find(|d| {
            d["text"]
                .as_str()
                .unwrap_or("")
                .contains("DESK-CONCURRENT-NONCE-A")
        })
        .expect("desktop delivery");
    let desk_text = desk_delivery["text"].as_str().unwrap();
    assert!(desk_text.contains("from=mgr:claude-desktop#"));
    assert!(desk_text.contains("(management)"));
    assert!(
        !desk_text.contains("web@w1:p1"),
        "desktop ask must never borrow Claude Code's pane identity: {desk_text}"
    );

    let cc_delivery = deliveries
        .iter()
        .find(|d| {
            d["text"]
                .as_str()
                .unwrap_or("")
                .contains("CLAUDE-CODE-CONCURRENT-NONCE-B")
        })
        .expect("claude code delivery");
    let cc_text = cc_delivery["text"].as_str().unwrap();
    assert!(
        !cc_text.contains("mgr:claude-desktop"),
        "ordinary Claude Code ask must never carry management identity: {cc_text}"
    );

    // Recipient `db@w1:p2` replies out-of-order: Claude Code first, then Claude Desktop.
    let db_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p2"),
        ("HERDR_SOCKET_PATH", hosts.herdr_alpha_socket.as_str()),
    ];
    assert!(
        sb.run_cmd(
            &["reply", &cc_ask_id, "--json"],
            &db_env,
            Some("ANSWER-FOR-CLAUDE-CODE-B"),
        )
        .status
        .success()
    );
    assert!(
        sb.run_cmd(
            &["reply", &desk_ask_id, "--json"],
            &db_env,
            Some("ANSWER-FOR-CLAUDE-DESKTOP-A"),
        )
        .status
        .success()
    );

    // Each caller retrieves its own answer with zero cross-wiring.
    let desk_res = desktop_mcp.call_tool(4, "get_result", json!({ "id": desk_ask_id }), None);
    assert_eq!(desk_res["result"]["isError"], false);
    assert_eq!(
        desk_res["result"]["structuredContent"]["data"]["reply"]["body"],
        "ANSWER-FOR-CLAUDE-DESKTOP-A"
    );
    assert_eq!(
        desk_res["result"]["structuredContent"]["data"]["from"]["id"],
        "mgr:claude-desktop"
    );
    assert!(desk_res["result"]["structuredContent"]["data"]["from"]["pane_id"].is_null());

    let cc_res = claude_code_mcp.call_tool(4, "get_result", json!({ "id": cc_ask_id }), None);
    assert_eq!(cc_res["result"]["isError"], false);
    assert_eq!(
        cc_res["result"]["structuredContent"]["data"]["reply"]["body"],
        "ANSWER-FOR-CLAUDE-CODE-B"
    );
    assert_eq!(
        cc_res["result"]["structuredContent"]["data"]["from"]["pane_id"],
        "w1:p1"
    );

    desktop_mcp.close_and_wait();
    claude_code_mcp.close_and_wait();

    // Non-escalation: even while valid 0600 Claude Desktop credentials remain on disk,
    // Claude Code CLI (`com.anthropic.claude-code`, SAME Team ID `Q6L2SF6YDW`),
    // `Claude Code URL Handler.app`, unverified `Claude Helper.app`, and unsigned helpers
    // MUST ALL be rejected (`tools/list -> []`, `ask_agent`/`get_result -> auth_denied`) with
    // ZERO additional deliveries!
    let deliveries_before_attack = sb.deliveries().len();

    let claude_cli_chain = mock_helper_launch_chain(
        &claude_app,
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        vec![mock_process_node(
            2001,
            1000,
            2_000_000,
            PathBuf::from("/Users/test/.local/share/claude/versions/2.1.339"),
            false,
            mock_signed_sig(
                "com.anthropic.claude-code",
                EXPECTED_TEAM_ID,
                SigningPolicy::AppleGenericDeveloperId,
                false,
            ),
        )],
        &sb.patmat_bin(),
    );

    let claude_cli_named_chain = mock_helper_launch_chain(
        &claude_app,
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        vec![mock_process_node(
            2002,
            1000,
            2_000_000,
            PathBuf::from("/Users/test/.local/bin/claude"),
            false,
            mock_signed_sig(
                "com.anthropic.claude-code",
                EXPECTED_TEAM_ID,
                SigningPolicy::AppleGenericDeveloperId,
                false,
            ),
        )],
        &sb.patmat_bin(),
    );

    let url_handler_app = sb.create_mock_app(
        "Claude Code URL Handler",
        "com.anthropic.claude-code-url-handler",
        EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let url_handler_chain = mock_direct_launch_chain(
        &url_handler_app,
        "com.anthropic.claude-code",
        EXPECTED_TEAM_ID,
        &sb.patmat_bin(),
    );

    let unverified_claude_helper_chain = mock_helper_launch_chain(
        &claude_app,
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        vec![mock_process_node(
            2003,
            1000,
            2_000_000,
            claude_app.join("Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"),
            true,
            mock_signed_sig(
                "com.anthropic.claudefordesktop.helper",
                EXPECTED_TEAM_ID,
                SigningPolicy::AppleGenericDeveloperId,
                false,
            ),
        )],
        &sb.patmat_bin(),
    );

    let unsigned_helper_chain = mock_helper_launch_chain(
        &claude_app,
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        vec![mock_process_node(
            2004,
            1000,
            2_000_000,
            claude_app.join("Contents/Helpers/unsigned-runner"),
            true,
            mock_unsigned_sig(),
        )],
        &sb.patmat_bin(),
    );

    for (label, bad_chain) in [
        ("claude_cli_versioned", claude_cli_chain),
        ("claude_cli_basename", claude_cli_named_chain),
        ("claude_code_url_handler", url_handler_chain),
        ("unverified_claude_helper", unverified_claude_helper_chain),
        ("unsigned_helper", unsigned_helper_chain),
    ] {
        sb.set_mock_chain(CLIENT_ID, &bad_chain);
        let mut rogue = sb.spawn_manage_mcp(CLIENT_ID, &claude_code_env);
        rogue.initialize();
        rogue.send_initialized();
        assert_eq!(
            rogue.tools_list(1)["result"]["tools"],
            json!([]),
            "{label} must see empty tools/list"
        );
        let denied_ask = rogue.call_tool(
            2,
            "ask_agent",
            json!({ "to": "herdr/beta/qa@w1:p3", "body": "escalated attempt" }),
            None,
        );
        assert_eq!(denied_ask["result"]["isError"], true);
        assert_eq!(
            denied_ask["result"]["structuredContent"]["error"]["code"], "auth_denied",
            "{label} ask_agent must return auth_denied"
        );
        let denied_res = rogue.call_tool(3, "get_result", json!({ "id": desk_ask_id }), None);
        assert_eq!(denied_res["result"]["isError"], true);
        assert_eq!(
            denied_res["result"]["structuredContent"]["error"]["code"], "auth_denied",
            "{label} get_result must return auth_denied"
        );
        rogue.close_and_wait();
    }

    assert_eq!(
        sb.deliveries().len(),
        deliveries_before_attack,
        "rejected callers must produce zero host deliveries"
    );

    // Pairing negative checks: `Claude Code URL Handler.app` (same Team ID `Q6L2SF6YDW`!),
    // wrong Team ID, wrong product bundle, and ad-hoc signature MUST all fail pairing (exit 9)
    // WITHOUT destroying the existing valid `claude-desktop` credential!
    let cred_path = sb
        .state_dir()
        .join("credentials")
        .join(format!("{CLIENT_ID}.token"));
    let orig_token = fs::read_to_string(&cred_path).expect("read original token");

    let bad_url_handler_bundle = sb.create_mock_app_custom(
        "ClaudeCodeUrlHandlerBad",
        json!({
            "bundle_id": "com.anthropic.claude-code-url-handler",
            "signing_id": "com.anthropic.claude-code",
            "team_id": EXPECTED_TEAM_ID,
            "signing_policy": "apple_generic_developer_id",
            "designated_requirement": "identifier \"com.anthropic.claude-code\" and anchor apple generic and certificate leaf[subject.OU] = \"Q6L2SF6YDW\"",
            "signature_valid": true
        }),
    );
    let bad_team_bundle = sb.create_mock_app(
        "ClaudeWrongTeam",
        EXPECTED_BUNDLE_ID,
        "WRONGTEAM99",
        SigningPolicy::AppleGenericDeveloperId,
    );
    let bad_adhoc_bundle = sb.create_mock_app(
        "ClaudeAdhoc",
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        SigningPolicy::Adhoc,
    );
    for bad_app in [bad_url_handler_bundle, bad_team_bundle, bad_adhoc_bundle] {
        let out = sb.pair_desktop(CLIENT_ID, &bad_app);
        assert_eq!(out.status.code(), Some(9));
        let err_doc: Value = serde_json::from_slice(&out.stdout).expect("parse pair error");
        assert_eq!(err_doc["error"]["code"], "auth_denied");
    }
    assert_eq!(
        fs::read_to_string(&cred_path).expect("credential preserved"),
        orig_token,
        "failed re-pair must preserve existing valid credential"
    );

    // Restore valid chain and verify the preserved credential still works cleanly.
    sb.set_mock_chain(CLIENT_ID, &direct_chain);
    let mut restored = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    assert_eq!(
        restored.tools_list(1)["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    restored.close_and_wait();
}

#[test]
fn claude_desktop_disable_vs_revoke_disables_immediately_and_preserves_history() {
    let sb = DesktopSandbox::new();
    let hosts = sb.seed_two_host_roster();
    sb.approve_cli_auth();
    let (_claude_app, _direct_chain) = pair_valid_claude_desktop(&sb);

    let cred_path = sb
        .state_dir()
        .join("credentials")
        .join(format!("{CLIENT_ID}.token"));

    // 1. Complete one answered ask so we can prove history survives disable AND revocation.
    let mut mcp1 = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    mcp1.initialize();
    mcp1.send_initialized();
    let ask1 = mcp1.call_tool(
        1,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "HISTORY-NONCE-19" }),
        None,
    );
    let ask1_id = ask1["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        sb.run_cmd(
            &["reply", &ask1_id, "--json"],
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p3"),
                ("HERDR_SOCKET_PATH", hosts.herdr_beta_socket.as_str()),
            ],
            Some("HISTORY-ANSWER-19"),
        )
        .status
        .success()
    );

    // 2. Disable connection only (close MCP without revoking): active_connections -> 0,
    //    credential remains on disk, re-enabling still works.
    mcp1.close_and_wait();
    let conns_disabled = sb.connections_json();
    let rec = conns_disabled["data"]["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == CLIENT_ID)
        .unwrap();
    assert_eq!(rec["active_connections"], 0);
    assert!(cred_path.exists());

    // 3. Reconnect, open an in-flight waiter, then REVOKE `claude-desktop`.
    let mut mcp2 = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    mcp2.initialize();
    mcp2.send_initialized();
    let ask2 = mcp2.call_tool(
        2,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "INFLIGHT-BEFORE-REVOKE-19" }),
        None,
    );
    let ask2_id = ask2["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    mcp2.send_tool_call(
        3,
        "get_result",
        json!({ "id": ask2_id, "wait_seconds": 30 }),
        None,
    );
    assert!(sb.wait_for_waiters(1, Duration::from_secs(3)));

    let rev = sb.revoke_desktop(CLIENT_ID);
    assert!(rev.status.success());
    let rev_doc: Value = serde_json::from_slice(&rev.stdout).expect("parse revoke json");
    assert_eq!(rev_doc["data"]["credential_removed"], true);
    assert!(!cred_path.exists(), "credential file must be deleted");

    // In-flight waiter terminates immediately with `credential_revoked`.
    let waiter_resp = mcp2.recv();
    assert_eq!(waiter_resp["id"], 3);
    assert_eq!(waiter_resp["result"]["isError"], true);
    assert_eq!(
        waiter_resp["result"]["structuredContent"]["error"]["code"],
        "credential_revoked"
    );

    // Already-open MCP session immediately returns `[]` on `tools/list` and denies `ask_agent`
    // and `get_result`.
    assert_eq!(mcp2.tools_list(4)["result"]["tools"], json!([]));
    for (rpc_id, tool, args) in [
        (
            5,
            "ask_agent",
            json!({ "to": "herdr/beta/qa@w1:p3", "body": "after revoke" }),
        ),
        (6, "get_result", json!({ "id": ask1_id })),
    ] {
        let resp = mcp2.call_tool(rpc_id, tool, args, None);
        assert_eq!(resp["result"]["isError"], true);
        let code = resp["result"]["structuredContent"]["error"]["code"]
            .as_str()
            .unwrap();
        assert!(
            code == "credential_revoked" || code == "auth_denied",
            "expected credential_revoked/auth_denied on {tool}, got {code}"
        );
    }
    mcp2.close_and_wait();

    // Fresh MCP process after revoke also sees `[]` and `auth_denied`.
    let mut mcp3 = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    mcp3.initialize();
    mcp3.send_initialized();
    assert_eq!(mcp3.tools_list(1)["result"]["tools"], json!([]));
    let fresh_ask = mcp3.call_tool(
        2,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "fresh after revoke" }),
        None,
    );
    assert_eq!(fresh_ask["result"]["isError"], true);
    assert_eq!(
        fresh_ask["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    let fresh_get = mcp3.call_tool(3, "get_result", json!({ "id": ask1_id }), None);
    assert_eq!(fresh_get["result"]["isError"], true);
    assert_eq!(
        fresh_get["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    mcp3.close_and_wait();

    // Historical reply remains readable via explicit management CLI (`patmat manage result`).
    let cli_hist = sb.run_cmd(&["manage", "result", &ask1_id, "--json"], &[], None);
    assert!(cli_hist.status.success());
    let hist_doc: Value = serde_json::from_slice(&cli_hist.stdout).expect("parse history json");
    assert_eq!(hist_doc["data"]["reply"]["body"], "HISTORY-ANSWER-19");
    assert_eq!(hist_doc["data"]["from"]["id"], "mgr:claude-desktop");
}

#[test]
fn claude_desktop_temp_home_config_registration_preserves_entries_and_claude_code_config() {
    let sb = DesktopSandbox::new();
    let home = sb.home_dir();
    let exe = Path::new("/Users/example/.local/bin/patmat");

    let profile = profile_for_client(CLIENT_ID).expect("claude-desktop profile registered");
    assert_eq!(profile.expected_identity().bundle_id, EXPECTED_BUNDLE_ID);
    assert_eq!(profile.expected_identity().signing_id, EXPECTED_SIGNING_ID);
    assert_eq!(profile.expected_identity().team_id, EXPECTED_TEAM_ID);

    let plan = profile.registration(exe);
    validate_registration_plan(&plan).expect("valid registration plan");
    assert_eq!(plan.format, RegistrationFormat::JsonMcpServers);
    assert_eq!(
        plan.isolation,
        ConfigIsolation::DesktopDedicated {
            default_config_path: DEFAULT_CONFIG_PATH.to_string(),
        }
    );

    // Seed temp HOME with both `claude_desktop_config.json` and `~/.claude.json` (0600).
    let desktop_cfg_dir = home.join("Library/Application Support/Claude");
    fs::create_dir_all(&desktop_cfg_dir).expect("create Claude config dir");
    let desktop_cfg_path = desktop_cfg_dir.join("claude_desktop_config.json");
    let claude_code_cfg_path = home.join(".claude.json");

    let initial_desktop_cfg = json!({
        "globalShortcut": "Cmd+Shift+Space",
        "preferences": { "quickEntryShortcut": "off" },
        "mcpServers": {
            "filesystem": {
                "command": "/opt/homebrew/bin/npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
            },
            "github": {
                "command": "/usr/local/bin/github-mcp",
                "args": ["stdio"]
            }
        }
    });
    fs::write(
        &desktop_cfg_path,
        serde_json::to_string_pretty(&initial_desktop_cfg).unwrap(),
    )
    .expect("write desktop config");
    fs::set_permissions(&desktop_cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    let initial_claude_code_raw = serde_json::to_string_pretty(&json!({
        "mcpServers": {
            "grok-go": { "command": "/usr/local/bin/grok-go", "args": [] }
        },
        "projects": { "/Users/example/work": { "hasTrustDialogAccepted": true } }
    }))
    .unwrap();
    fs::write(&claude_code_cfg_path, &initial_claude_code_raw).expect("write ~/.claude.json");
    fs::set_permissions(&claude_code_cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Merge `patmat-manage` into temp `claude_desktop_config.json`.
    let parsed_before: Value =
        serde_json::from_str(&fs::read_to_string(&desktop_cfg_path).unwrap()).unwrap();
    let merged = merge_json_mcp_server_entry(&parsed_before, exe, CLIENT_ID).expect("merge entry");
    let merged_raw = serde_json::to_string_pretty(&merged).unwrap();
    fs::write(&desktop_cfg_path, &merged_raw).expect("write merged desktop config");

    // Verify unrelated entries preserved, `patmat-manage` added cleanly, zero credentials in file.
    let reread: Value =
        serde_json::from_str(&fs::read_to_string(&desktop_cfg_path).unwrap()).unwrap();
    assert_eq!(reread["globalShortcut"], "Cmd+Shift+Space");
    assert_eq!(reread["preferences"]["quickEntryShortcut"], "off");
    assert_eq!(
        reread["mcpServers"]["filesystem"]["command"],
        "/opt/homebrew/bin/npx"
    );
    assert_eq!(
        reread["mcpServers"]["github"]["command"],
        "/usr/local/bin/github-mcp"
    );
    assert_eq!(
        reread["mcpServers"]["patmat-manage"]["command"],
        "/Users/example/.local/bin/patmat"
    );
    assert_eq!(
        reread["mcpServers"]["patmat-manage"]["args"],
        json!(["mcp", "--manage", "--client", "claude-desktop"])
    );
    let lower_merged = merged_raw.to_ascii_lowercase();
    for forbidden in ["token", "credential", "secret", "password", "bearer"] {
        assert!(
            !lower_merged.contains(forbidden),
            "claude_desktop_config.json must never contain credential keyword {forbidden}"
        );
    }

    // `~/.claude.json` MUST remain byte-for-byte untouched!
    assert_eq!(
        fs::read_to_string(&claude_code_cfg_path).unwrap(),
        initial_claude_code_raw,
        "Claude Code ~/.claude.json must never be modified by Claude Desktop registration"
    );

    // Removal preserves unrelated entries and keeps `~/.claude.json` untouched.
    let removed = remove_json_mcp_server_entry(&reread).expect("remove entry");
    fs::write(
        &desktop_cfg_path,
        serde_json::to_string_pretty(&removed).unwrap(),
    )
    .expect("write after removal");
    let after_remove: Value =
        serde_json::from_str(&fs::read_to_string(&desktop_cfg_path).unwrap()).unwrap();
    assert!(after_remove["mcpServers"].get("patmat-manage").is_none());
    assert!(after_remove["mcpServers"].get("filesystem").is_some());
    assert!(after_remove["mcpServers"].get("github").is_some());
    assert_eq!(after_remove["globalShortcut"], "Cmd+Shift+Space");
    assert_eq!(
        fs::read_to_string(&claude_code_cfg_path).unwrap(),
        initial_claude_code_raw
    );

    // Malformed config fails cleanly without mutating or crashing.
    assert!(merge_json_mcp_server_entry(&json!(["not-an-object"]), exe, CLIENT_ID).is_err());
    assert!(
        merge_json_mcp_server_entry(&json!({ "mcpServers": "broken" }), exe, CLIENT_ID).is_err()
    );

    // Symlink preservation test: if a user symlinks `claude_desktop_config.json` to a dotfile
    // repository, reading/updating through the symlink target preserves the symlink itself.
    let real_target = home.join("dotfiles/claude_desktop_config.json");
    fs::create_dir_all(real_target.parent().unwrap()).unwrap();
    fs::write(
        &real_target,
        serde_json::to_string_pretty(&initial_desktop_cfg).unwrap(),
    )
    .unwrap();
    fs::remove_file(&desktop_cfg_path).unwrap();
    symlink(&real_target, &desktop_cfg_path).expect("create config symlink");
    let resolved = fs::canonicalize(&desktop_cfg_path).unwrap();
    let sym_doc: Value = serde_json::from_str(&fs::read_to_string(&resolved).unwrap()).unwrap();
    let sym_merged = merge_json_mcp_server_entry(&sym_doc, exe, CLIENT_ID).unwrap();
    fs::write(
        &resolved,
        serde_json::to_string_pretty(&sym_merged).unwrap(),
    )
    .unwrap();
    assert!(
        fs::symlink_metadata(&desktop_cfg_path)
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlink must be preserved when updating canonical target"
    );
    let sym_readback: Value =
        serde_json::from_str(&fs::read_to_string(&desktop_cfg_path).unwrap()).unwrap();
    assert!(sym_readback["mcpServers"].get("patmat-manage").is_some());
    assert!(sym_readback["mcpServers"].get("filesystem").is_some());
}

#[test]
fn claude_desktop_ignores_spoofed_conversation_metadata_under_real_verified_chain() {
    let sb = DesktopSandbox::new();
    sb.seed_two_host_roster();
    sb.approve_cli_auth();
    let (_claude_app, _direct_chain) = pair_valid_claude_desktop(&sb);

    let mut mcp = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    mcp.initialize();
    mcp.send_initialized();

    let r1 = mcp.call_tool(
        1,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "meta check 1" }),
        Some(json!({ "conversation_id": "forged-1", "session_id": "s1", "thread_id": "t1" })),
    );
    let r2 = mcp.call_tool(
        2,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "meta check 2" }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": "foreign-codex-thread" } })),
    );
    let r3 = mcp.call_tool(
        3,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "meta check 3" }),
        None,
    );

    let c1 = r1["result"]["structuredContent"]["data"]["from"]["conversation_id"]
        .as_str()
        .unwrap();
    let c2 = r2["result"]["structuredContent"]["data"]["from"]["conversation_id"]
        .as_str()
        .unwrap();
    let c3 = r3["result"]["structuredContent"]["data"]["from"]["conversation_id"]
        .as_str()
        .unwrap();
    assert!(c1.starts_with("v_"));
    assert_eq!(c1, c2);
    assert_eq!(c1, c3);
    mcp.close_and_wait();
}

#[test]
fn claude_desktop_v2_disclaimer_policy_rejects_direct_stale_v1_bad_argv_shell_and_live_drift() {
    let sb = DesktopSandbox::new();
    sb.seed_two_host_roster();
    sb.approve_cli_auth();
    let (claude_app, valid_v2_chain) = pair_valid_claude_desktop(&sb);

    let disclaimer_exe = claude_app.join(DISCLAIMER_HELPER_RELATIVE_PATH);
    let disclaimer_str = disclaimer_exe.to_string_lossy().into_owned();
    let peer_exe =
        fs::canonicalize(sb.patmat_bin()).unwrap_or_else(|_| sb.patmat_bin().to_path_buf());
    let peer_str = peer_exe.to_string_lossy().into_owned();
    let peer_ctx = PeerArgvContext {
        canonical_peer_executable: &peer_exe,
        trusted_patmat_executable: &peer_exe,
    };

    // 1. Direct launch (0 hops) MUST fail closed under policy v2 (`allow_direct_launch = false`).
    let direct_chain = mock_direct_launch_chain(
        &claude_app,
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        &sb.patmat_bin(),
    );

    // 2. Shell-launched `disclaimer` (`patmat-rs <- disclaimer <- /bin/zsh`, no Claude.app anchor).
    let shell_launched_disclaimer = VerifiedChain {
        paired_app_path: claude_app.clone(),
        paired_bundle_id: EXPECTED_BUNDLE_ID.to_string(),
        paired_team_id: EXPECTED_TEAM_ID.to_string(),
        peer: valid_v2_chain.peer.clone(),
        intermediates: vec![
            mock_process_node_with_role(
                2001,
                2000,
                2_500_000,
                disclaimer_exe.clone(),
                true,
                mock_signed_sig(
                    DISCLAIMER_HELPER_SIGNING_ID,
                    EXPECTED_TEAM_ID,
                    SigningPolicy::AppleGenericDeveloperId,
                    false,
                ),
                Some(ProcessArgvRole::ClaudeDisclaimerMcp),
            ),
            mock_process_node(
                2000,
                1,
                2_000_000,
                PathBuf::from("/bin/zsh"),
                false,
                mock_signed_sig(
                    "com.apple.zsh",
                    "APPLE",
                    SigningPolicy::AppleGenericDeveloperId,
                    false,
                ),
            ),
        ],
        anchor: None,
        truncated: true,
    };

    // 3. Disallowed `disclaimer` argv modes (`--exec`, `--ports-only`, `--responsible`, extra arg,
    //    wrong peer path, wrong client, no peer context) all classify to `None` and fail closed.
    let bad_argv_cases: &[(&str, Vec<&str>)] = &[
        (
            "disclaimer_exec",
            vec![
                &disclaimer_str,
                "--exec",
                "--",
                &peer_str,
                "mcp",
                "--manage",
                "--client",
                CLIENT_ID,
            ],
        ),
        (
            "disclaimer_ports_only",
            vec![
                &disclaimer_str,
                "--ports-only",
                "--",
                &peer_str,
                "mcp",
                "--manage",
                "--client",
                CLIENT_ID,
            ],
        ),
        (
            "disclaimer_responsible",
            vec![
                &disclaimer_str,
                "--responsible",
                "--",
                &peer_str,
                "mcp",
                "--manage",
                "--client",
                CLIENT_ID,
            ],
        ),
        (
            "disclaimer_extra_arg",
            vec![
                &disclaimer_str,
                "--pgroup",
                "--",
                &peer_str,
                "mcp",
                "--manage",
                "--client",
                CLIENT_ID,
                "--verbose",
            ],
        ),
        (
            "disclaimer_wrong_peer",
            vec![
                &disclaimer_str,
                "--pgroup",
                "--",
                "/tmp/other-patmat-rs",
                "mcp",
                "--manage",
                "--client",
                CLIENT_ID,
            ],
        ),
        (
            "disclaimer_wrong_client",
            vec![
                &disclaimer_str,
                "--pgroup",
                "--",
                &peer_str,
                "mcp",
                "--manage",
                "--client",
                "codex-desktop",
            ],
        ),
    ];

    assert_eq!(
        classify_process_argv(
            &disclaimer_exe,
            &[
                &disclaimer_str,
                "--pgroup",
                "--",
                &peer_str,
                "mcp",
                "--manage",
                "--client",
                CLIENT_ID,
            ],
        ),
        None,
        "classify_process_argv without peer context must fail closed"
    );

    // 4. Duplicate `disclaimer` (2 hops) and missing anchor `bundle_id`.
    let dup_disclaimer_chain = mock_helper_launch_chain(
        &claude_app,
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        vec![
            mock_process_node_with_role(
                0,
                0,
                0,
                disclaimer_exe.clone(),
                true,
                mock_signed_sig(
                    DISCLAIMER_HELPER_SIGNING_ID,
                    EXPECTED_TEAM_ID,
                    SigningPolicy::AppleGenericDeveloperId,
                    false,
                ),
                Some(ProcessArgvRole::ClaudeDisclaimerMcp),
            ),
            mock_process_node_with_role(
                0,
                0,
                0,
                disclaimer_exe.clone(),
                true,
                mock_signed_sig(
                    DISCLAIMER_HELPER_SIGNING_ID,
                    EXPECTED_TEAM_ID,
                    SigningPolicy::AppleGenericDeveloperId,
                    false,
                ),
                Some(ProcessArgvRole::ClaudeDisclaimerMcp),
            ),
        ],
        &sb.patmat_bin(),
    );

    let mut missing_anchor_bid_chain = valid_v2_chain.clone();
    missing_anchor_bid_chain
        .anchor
        .as_mut()
        .unwrap()
        .signature
        .bundle_id = None;

    let mut rejected_chains: Vec<(&str, VerifiedChain)> = vec![
        ("direct_launch_denied_in_v2", direct_chain.clone()),
        ("shell_launched_disclaimer", shell_launched_disclaimer),
        ("duplicate_disclaimer_two_hops", dup_disclaimer_chain),
        ("missing_anchor_bundle_id", missing_anchor_bid_chain),
    ];

    for (label, argv) in bad_argv_cases {
        let role = classify_process_argv_with_peer(&disclaimer_exe, argv, Some(&peer_ctx), |p| {
            Some(p.to_path_buf())
        });
        assert_eq!(role, None, "{label} must classify to None");
        let mut chain = valid_v2_chain.clone();
        chain.intermediates[0].argv_role = role;
        rejected_chains.push((label, chain));
    }

    for (label, bad_chain) in &rejected_chains {
        sb.set_mock_chain(CLIENT_ID, bad_chain);
        let mut mcp = sb.spawn_manage_mcp(CLIENT_ID, &[]);
        mcp.initialize();
        mcp.send_initialized();
        assert_eq!(
            mcp.tools_list(1)["result"]["tools"],
            json!([]),
            "{label}: tools/list must be empty"
        );
        let ask = mcp.call_tool(
            2,
            "ask_agent",
            json!({ "to": "herdr/beta/qa@w1:p3", "body": format!("denied {label}") }),
            None,
        );
        assert_eq!(ask["result"]["isError"], true);
        assert_eq!(
            ask["result"]["structuredContent"]["error"]["code"], "auth_denied",
            "{label}: ask_agent must return auth_denied"
        );
        mcp.close_and_wait();
    }
    assert!(
        sb.deliveries().is_empty(),
        "rejected callers must produce zero host deliveries"
    );

    // 5. Mid-connection provenance change: open an authorized v2 session, then drift the chain to
    //    `--ports-only` / direct launch -> the very next `tools/list` immediately returns `[]` and
    //    `ask_agent` returns `auth_denied` with zero host deliveries.
    sb.set_mock_chain(CLIENT_ID, &valid_v2_chain);
    let mut live_mcp = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    live_mcp.initialize();
    live_mcp.send_initialized();
    assert_eq!(
        live_mcp.tools_list(1)["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    sb.set_mock_chain(CLIENT_ID, &direct_chain);
    assert_eq!(
        live_mcp.tools_list(2)["result"]["tools"],
        json!([]),
        "live drift to direct launch must immediately drop tools/list to []"
    );
    let live_denied = live_mcp.call_tool(
        3,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "mid-connection drift" }),
        None,
    );
    assert_eq!(live_denied["result"]["isError"], true);
    assert_eq!(
        live_denied["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    live_mcp.close_and_wait();
    assert!(sb.deliveries().is_empty());

    // 6. Stale v1 policy persisted in SQLite (`version: 2`, `allowed_launch_chain.policy_version: 1`,
    //    `allow_direct_launch: true`) MUST fail closed and require Touch ID re-pair!
    sb.stop_daemon();
    {
        let store = patmat_store::Store::open(sb.state_dir(), 1_797_118_200_000).unwrap();
        let rec = store
            .get_management_client(CLIENT_ID)
            .unwrap()
            .expect("claude-desktop client record");
        let mut stored_origin: Value = serde_json::from_str(&rec.origin_requirement).unwrap();
        stored_origin["allowed_launch_chain"] = json!({
            "policy_version": 1,
            "allow_direct_launch": true,
            "allowed_helpers": []
        });
        let updated = store
            .connection()
            .execute(
                "UPDATE management_clients SET origin_requirement = ?1 WHERE client_id = ?2",
                [
                    serde_json::to_string(&stored_origin).unwrap(),
                    CLIENT_ID.to_string(),
                ],
            )
            .unwrap();
        assert_eq!(updated, 1);
    }

    sb.set_mock_chain(CLIENT_ID, &valid_v2_chain);
    let mut stale_mcp = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    stale_mcp.initialize();
    stale_mcp.send_initialized();
    assert_eq!(
        stale_mcp.tools_list(1)["result"]["tools"],
        json!([]),
        "stale v1 claude-desktop policy must fail closed"
    );
    let stale_call = stale_mcp.call_tool(2, "list_agents", json!({}), None);
    assert_eq!(stale_call["result"]["isError"], true);
    assert_eq!(
        stale_call["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    assert!(
        stale_call["result"]["structuredContent"]["error"]["next_step"]
            .as_str()
            .unwrap_or("")
            .contains("manage pair"),
        "stale v1 policy error should direct user to re-pair"
    );
    stale_mcp.close_and_wait();
    assert!(sb.deliveries().is_empty());
}

#[test]
fn f4_f5_claude_peer_identity_and_verified_rust_binary_disclaimer_roundtrip() {
    let mut sb = DesktopSandbox::new();
    sb.seed_two_host_roster();
    sb.approve_cli_auth();
    sb.clear_mock_chains();

    let claude_app = sb.create_mock_app(
        "Claude",
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );

    // F5 (default binary): `manage pair claude-desktop --json` emits the daemon's canonical
    // verified `patmat-rs` binary (NEVER `~/.local/bin/patmat` Bash shim).
    let expected_default = fs::canonicalize(sb.patmat_bin()).expect("canonical default patmat-rs");
    let pair1 = sb.pair_desktop(CLIENT_ID, &claude_app);
    assert!(
        pair1.status.success(),
        "claude default pair failed: {}",
        String::from_utf8_lossy(&pair1.stderr)
    );
    let pair1_doc: Value = serde_json::from_slice(&pair1.stdout).expect("parse pair1 json");
    let snippet1 = pair1_doc["data"]["registration_snippet"]
        .as_str()
        .expect("snippet1");
    let (cmd1, args1) = parse_json_registration_snippet(snippet1);
    assert_eq!(PathBuf::from(&cmd1), expected_default);
    assert_eq!(args1, vec!["mcp", "--manage", "--client", CLIENT_ID]);
    assert!(!cmd1.ends_with("/.local/bin/patmat"));

    // F5 (spaces + symlink): daemon invoked via symlink -> spaced path emits exact canonical path
    // with spaces and zero credential leakage.
    let (canonical_spaced_bin, symlink_bin) = sb.use_spaced_symlinked_patmat_bin();
    assert_ne!(canonical_spaced_bin, symlink_bin);
    assert!(canonical_spaced_bin.to_string_lossy().contains(' '));

    let pair2 = sb.pair_desktop(CLIENT_ID, &claude_app);
    assert!(
        pair2.status.success(),
        "claude spaced/symlink pair failed: {}",
        String::from_utf8_lossy(&pair2.stderr)
    );
    let pair2_doc: Value = serde_json::from_slice(&pair2.stdout).expect("parse pair2 json");
    let cred_path = PathBuf::from(pair2_doc["data"]["credential_path"].as_str().unwrap());
    let token = fs::read_to_string(&cred_path).unwrap().trim().to_string();
    let snippet2 = pair2_doc["data"]["registration_snippet"]
        .as_str()
        .expect("snippet2");
    let restart2 = pair2_doc["data"]["restart_instructions"]
        .as_str()
        .expect("restart2");
    assert!(!snippet2.contains(&token));
    assert!(!restart2.contains(&token));
    assert!(!String::from_utf8_lossy(&pair2.stdout).contains(&token));
    let (parsed_cmd, parsed_args) = parse_json_registration_snippet(snippet2);
    assert_eq!(PathBuf::from(&parsed_cmd), canonical_spaced_bin);
    assert_eq!(
        fs::canonicalize(&parsed_cmd).expect("canonicalized command"),
        canonical_spaced_bin
    );
    assert_eq!(parsed_args, vec!["mcp", "--manage", "--client", CLIENT_ID]);

    // F5 -> Claude disclaimer v2 provenance round-trip (NO policy relaxation!):
    // Feed the EXACT `command` and `args` parsed from `manage pair claude-desktop --json` into
    // `Contents/Helpers/disclaimer --pgroup -- <command> <args...>` and verify real canonical
    // classification succeeds, while a Bash shim at `~/.local/bin/patmat` is STILL rejected.
    let disclaimer_exe = claude_app.join(DISCLAIMER_HELPER_RELATIVE_PATH);
    let disclaimer_str = disclaimer_exe.to_string_lossy().into_owned();
    let peer_ctx = PeerArgvContext {
        canonical_peer_executable: &canonical_spaced_bin,
        trusted_patmat_executable: &canonical_spaced_bin,
    };
    let mut generated_argv: Vec<&str> = vec![&disclaimer_str, "--pgroup", "--", &parsed_cmd];
    for a in &parsed_args {
        generated_argv.push(a.as_str());
    }
    assert_eq!(
        generated_argv.len(),
        8,
        "Claude disclaimer v2 requires exact 8-arg argv"
    );
    let classified_role =
        classify_process_argv_with_peer(&disclaimer_exe, &generated_argv, Some(&peer_ctx), |p| {
            fs::canonicalize(p).ok()
        });
    assert_eq!(
        classified_role,
        Some(ProcessArgvRole::ClaudeDisclaimerMcp),
        "registration command emitted by manage pair must pass strict Claude disclaimer v2 check"
    );

    // Confirm a Bash shim path (like old `~/.local/bin/patmat`) STILL fails Claude disclaimer v2!
    let shim_path = sb.home_dir().join(".local/bin/patmat");
    fs::create_dir_all(shim_path.parent().unwrap()).unwrap();
    fs::write(&shim_path, "#!/bin/bash\nexec patmat-rs \"$@\"\n").unwrap();
    let shim_str = shim_path.to_string_lossy().into_owned();
    let shim_role = classify_process_argv_with_peer(
        &disclaimer_exe,
        &[
            &disclaimer_str,
            "--pgroup",
            "--",
            &shim_str,
            "mcp",
            "--manage",
            "--client",
            CLIENT_ID,
        ],
        Some(&peer_ctx),
        |p| fs::canonicalize(p).ok(),
    );
    assert_eq!(
        shim_role, None,
        "Claude disclaimer v2 must still reject Bash shim path"
    );

    // Build end-to-end VerifiedChain from that exact classified disclaimer node and verify both
    // F4 wrong-peer rejection AND positive end-to-end authentication!
    let helper = mock_process_node_with_role(
        0,
        0,
        0,
        disclaimer_exe,
        true,
        mock_signed_sig(
            DISCLAIMER_HELPER_SIGNING_ID,
            EXPECTED_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
        classified_role,
    );
    let valid_generated_chain = mock_helper_launch_chain(
        &claude_app,
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        vec![helper],
        &canonical_spaced_bin,
    );
    assert_f4_wrong_peers_rejected(
        &sb,
        CLIENT_ID,
        &valid_generated_chain,
        "mgr-00000000000000000000000000000000",
    );
}

#[test]
fn claude_desktop_plan_uses_shared_os_specific_dedicated_config_paths() {
    use patmat::desktop::plan::{
        DesktopIsolationKind, DesktopPlanContext, build_desktop_plan_for_platform,
    };
    use patmat::desktop::registration::{
        claude_desktop_config_path_for_os, target_os_supports_shared_cli_isolation,
    };
    use std::collections::HashMap;

    let sb = DesktopSandbox::new();
    let home = sb.home_dir();
    let win_appdata = sb.home_dir().join("FakeAppDataRoaming");

    // Seed distinct dedicated Claude Desktop configs for macOS, Linux, and Windows, plus an
    // unrelated Claude Code `~/.claude.json` that must never be conflated or modified.
    let claude_code_cfg = home.join(".claude.json");
    let claude_code_orig =
        r#"{"mcpServers":{"claude-code-only":{"command":"/usr/bin/true","args":[]}}}"#;
    fs::write(&claude_code_cfg, claude_code_orig).unwrap();

    let cases: [(&str, Option<&Path>, &str); 3] = [
        ("macos", None, "mac-server"),
        ("linux", None, "linux-server"),
        ("windows", Some(win_appdata.as_path()), "win-server"),
    ];

    for (target_os, appdata, server_name) in cases {
        let cfg_path = claude_desktop_config_path_for_os(target_os, home, appdata);
        fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
        let body = serde_json::to_string_pretty(&json!({
            "mcpServers": {
                server_name: { "command": "/usr/bin/true", "args": [] },
                "patmat-manage": {
                    "command": sb.patmat_bin().to_string_lossy(),
                    "args": ["mcp", "--manage", "--client", CLIENT_ID]
                }
            }
        }))
        .unwrap();
        fs::write(&cfg_path, body).unwrap();
    }

    let ctx = DesktopPlanContext {
        home_dir: home.to_path_buf(),
        applications_dirs: vec![home.join("Applications")],
        trusted_executable: sb.patmat_bin(),
        pairings: HashMap::new(),
        isolation_overrides: HashMap::new(),
    };

    for (target_os, appdata, server_name) in cases {
        let expected_path = claude_desktop_config_path_for_os(target_os, home, appdata);
        let report = build_desktop_plan_for_platform(
            &ctx,
            target_os,
            target_os_supports_shared_cli_isolation(target_os),
            appdata,
        );
        assert!(report.zero_credentials_in_plan);
        assert!(report.zero_credentials_in_configs);

        let cl = report
            .clients
            .iter()
            .find(|c| c.client_id == CLIENT_ID)
            .unwrap();
        assert_eq!(
            cl.config.isolation_kind,
            DesktopIsolationKind::DesktopDedicated
        );
        assert_eq!(
            cl.config.entry_path.as_deref(),
            Some(expected_path.to_string_lossy().as_ref())
        );
        assert!(cl.config.config_exists);
        assert!(cl.config.registered_in_config);
        assert_eq!(
            cl.config.preserved_unrelated_entries,
            vec![server_name.to_string()]
        );
        assert!(cl.config.auto_write_allowed);
    }

    assert_eq!(
        fs::read_to_string(&claude_code_cfg).unwrap(),
        claude_code_orig
    );
}
