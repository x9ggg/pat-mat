//! Isolated integration tests for Issue #16 (`antigravity-desktop`).
//!
//! Runs the real compiled `patmat-rs mcp --manage --client antigravity-desktop` binary against an
//! isolated daemon, isolated temp `HOME`, and two-host mock workspace (`herdr/alpha`, `herdr/beta`,
//! `hc/app`). Origin checks ALWAYS populate `test_origin_policy.json` `chains` (never
//! `allowed_clients`) so every call exercises the full production `evaluate_origin_with_invariants`
//! + `AntigravityDesktopProfile::evaluate_origin` pipeline end-to-end.
//!
//! Evidence level: `ISOLATED MCP PASS` (NOT `REAL DESKTOP PASS`; live GUI / Touch ID acceptance is
//! human-gated per ruling #83 Part 2).

#![cfg(feature = "test-support")]

#[path = "common/desktop.rs"]
mod desktop_common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use desktop_common::{
    DesktopSandbox, assert_f4_wrong_peers_rejected, mock_direct_launch_chain,
    mock_helper_launch_chain, mock_process_node, mock_signed_sig, mock_unsigned_sig,
    parse_json_registration_snippet,
};
use patmat::desktop::antigravity::{
    BUNDLE_ID, CLIENT_ID, LANGUAGE_SERVER_RELATIVE_PATH, LANGUAGE_SERVER_SIGNING_ID, PROFILE,
    TEAM_ID, apply_antigravity_registration, preview_antigravity_registration,
    remove_antigravity_registration,
};
use patmat::desktop::{
    ConfigIsolation, DesktopProfile, SigningPolicy, VerifiedChain, VerifiedCodeSignature,
    inspect_static_executable_cdhash, validate_registration_plan,
};
use serde_json::{Value, json};

fn antigravity_language_server_chain(app: &Path, patmat_exe: &Path) -> VerifiedChain {
    let ls_node = mock_process_node(
        0,
        0,
        0,
        app.join(LANGUAGE_SERVER_RELATIVE_PATH),
        true,
        mock_signed_sig(
            LANGUAGE_SERVER_SIGNING_ID,
            TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
    );
    mock_helper_launch_chain(app, BUNDLE_ID, TEAM_ID, vec![ls_node], patmat_exe)
}

fn agy_cli_standalone_chain(app: &Path, home_dir: &Path, patmat_exe: &Path) -> VerifiedChain {
    let agy_exe = home_dir.join(".local/bin/agy");
    let peer_exe = fs::canonicalize(patmat_exe).unwrap_or_else(|_| patmat_exe.to_path_buf());
    let peer_cdhash = inspect_static_executable_cdhash(&peer_exe);
    VerifiedChain {
        paired_app_path: app.to_path_buf(),
        paired_bundle_id: BUNDLE_ID.to_string(),
        paired_team_id: TEAM_ID.to_string(),
        peer: mock_process_node(
            4000,
            3500,
            4_000_000,
            peer_exe,
            false,
            VerifiedCodeSignature {
                valid: true,
                bundle_id: None,
                signing_id: Some("patmat-rs".to_string()),
                team_id: None,
                signing_policy: SigningPolicy::Adhoc,
                cdhash: peer_cdhash,
                matches_paired_requirement: false,
            },
        ),
        intermediates: vec![mock_process_node(
            3500,
            1,
            3_500_000,
            agy_exe,
            false,
            // Real `agy` CLI is signed by the SAME Google Team ID `EQHXZ8M8AV` with id `cli`.
            mock_signed_sig(
                "cli",
                TEAM_ID,
                SigningPolicy::AppleGenericDeveloperId,
                false,
            ),
        )],
        anchor: None,
        truncated: true,
    }
}

#[test]
fn antigravity_paired_cross_session_roundtrip_herdr_and_hc_and_requery() {
    let sb = DesktopSandbox::new();
    let hosts = sb.seed_two_host_roster();
    sb.approve_cli_auth();
    sb.clear_mock_chains();

    let agy_app = sb.create_mock_app(
        "Antigravity",
        BUNDLE_ID,
        TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );

    // 1. Pair `antigravity-desktop` and verify `0600` credential, zero secret leakage, and v2 record.
    let pair_out = sb.pair_desktop(CLIENT_ID, &agy_app);
    assert!(
        pair_out.status.success(),
        "pair failed: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );
    let pair_doc: Value = serde_json::from_slice(&pair_out.stdout).expect("parse pair json");
    assert_eq!(pair_doc["ok"], true);
    assert_eq!(pair_doc["data"]["client_id"], CLIENT_ID);
    assert_eq!(pair_doc["data"]["display_name"], "Antigravity Desktop");

    let cred_path = PathBuf::from(
        pair_doc["data"]["credential_path"]
            .as_str()
            .expect("credential_path"),
    );
    assert_eq!(
        fs::metadata(&cred_path)
            .expect("cred metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let token = fs::read_to_string(&cred_path)
        .expect("read token")
        .trim()
        .to_string();
    assert_eq!(token.len(), 64);
    assert!(!String::from_utf8_lossy(&pair_out.stdout).contains(&token));
    assert!(!String::from_utf8_lossy(&pair_out.stderr).contains(&token));

    let snippet = pair_doc["data"]["registration_snippet"]
        .as_str()
        .expect("registration_snippet");
    assert!(snippet.contains("patmat-manage"));
    assert!(snippet.contains("antigravity-desktop"));
    assert!(!snippet.contains(&token));

    // Verify persisted v2 OriginRequirementRecord carries `language_server` allowed_launch_chain.
    sb.stop_daemon();
    {
        let store = patmat_store::Store::open(sb.state_dir(), 1_797_118_200_000).unwrap();
        let rec = store
            .get_management_client(CLIENT_ID)
            .unwrap()
            .expect("stored antigravity-desktop record");
        let origin: Value = serde_json::from_str(&rec.origin_requirement).unwrap();
        assert_eq!(origin["version"], 2);
        assert_eq!(origin["client_id"], CLIENT_ID);
        assert_eq!(origin["bundle_id"], BUNDLE_ID);
        assert_eq!(origin["team_id"], TEAM_ID);
        assert_eq!(origin["signing_policy"], "apple_generic_developer_id");
        assert_eq!(origin["allowed_launch_chain"]["policy_version"], 1);
        assert_eq!(origin["allowed_launch_chain"]["allow_direct_launch"], false);
        assert_eq!(
            origin["allowed_launch_chain"]["allowed_helpers"][0]["role"],
            "language_server"
        );
        assert_eq!(
            origin["allowed_launch_chain"]["allowed_helpers"][0]["relative_executable_path"],
            LANGUAGE_SERVER_RELATIVE_PATH
        );
    }

    // 2. Activate verified `language_server` chain and start real compiled MCP server.
    let valid_chain = antigravity_language_server_chain(&agy_app, &sb.patmat_bin());
    sb.set_mock_chain(CLIENT_ID, &valid_chain);

    let mcp_log = sb.state_dir().join("antigravity-mcp.log");
    let mut mcp = sb.spawn_manage_mcp(
        CLIENT_ID,
        &[("PATMAT_MCP_LOG", mcp_log.to_str().expect("utf8 log path"))],
    );

    let init_resp = mcp.initialize();
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "patmat-manage");
    mcp.send_initialized();

    let list_resp = mcp.tools_list(2);
    let tool_names: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(tool_names, vec!["list_agents", "ask_agent", "get_result"]);

    // Ordinary & Phase-3 tools must be rejected with -32602.
    for forbidden in [
        "who",
        "ask",
        "reply",
        "tell",
        "spawn",
        "dismiss",
        "read_screen",
        "answer_dialog",
        "send_message",
    ] {
        let resp = mcp.call_tool(90, forbidden, json!({}), None);
        assert_eq!(
            resp["error"]["code"], -32602,
            "forbidden tool {forbidden} must return -32602"
        );
    }

    // 3. Cross-session discovery via `list_agents`: sees herdr/alpha, herdr/beta, and hc/app.
    let agents_resp = mcp.call_tool(3, "list_agents", json!({}), None);
    assert_eq!(agents_resp["result"]["isError"], false);
    let agents = agents_resp["result"]["structuredContent"]["data"]["agents"]
        .as_array()
        .expect("agents array");
    let addrs: Vec<&str> = agents
        .iter()
        .map(|a| a["address"].as_str().expect("address"))
        .collect();
    assert!(addrs.contains(&"herdr/alpha/web@w1:p1"));
    assert!(addrs.contains(&"herdr/alpha/db@w1:p2"));
    assert!(addrs.contains(&"herdr/beta/db@w1:p2"));
    assert!(addrs.contains(&"herdr/beta/qa@w1:p3"));
    assert!(addrs.contains(&"hc/app/ops@t1"));

    // Ambiguous target `db` across alpha/beta must fail without delivering anything.
    let ambig = mcp.call_tool(
        4,
        "ask_agent",
        json!({ "to": "db", "body": "ambiguous check" }),
        None,
    );
    assert_eq!(ambig["result"]["isError"], true);
    assert_eq!(
        ambig["result"]["structuredContent"]["error"]["code"],
        "ambiguous_target"
    );
    assert!(sb.deliveries().is_empty());

    // 4. `herdr` round-trip with unique nonce + spoofed `_meta` (P0-C: must stay ConnectionLocal).
    let herdr_nonce = "AGY_DESKTOP_HERDR_NONCE_20261213_ALPHA";
    let herdr_reply_nonce = "AGY_HERDR_REPLY_20261213_OK";
    let ask_herdr = mcp.call_tool(
        5,
        "ask_agent",
        json!({
            "to": "herdr/beta/db@w1:p2",
            "subject": "Antigravity herdr check",
            "body": format!("Confirm schema nonce={herdr_nonce}")
        }),
        Some(json!({
            "conversation_id": "spoofed-conv-1",
            "session_id": "spoofed-sess-1",
            "thread_id": "spoofed-thread-1",
            "x-codex-turn-metadata": { "thread_id": "codex-must-not-apply" }
        })),
    );
    assert_eq!(ask_herdr["result"]["isError"], false);
    let hdata = &ask_herdr["result"]["structuredContent"]["data"];
    let herdr_ask_id = hdata["id"].as_str().expect("herdr ask id").to_string();
    let orig_conn_id = hdata["from"]["connection_id"]
        .as_str()
        .expect("connection_id")
        .to_string();
    let orig_conv_id = hdata["from"]["conversation_id"]
        .as_str()
        .expect("conversation_id")
        .to_string();
    assert_eq!(hdata["from"]["type"], "management");
    assert_eq!(hdata["from"]["id"], "mgr:antigravity-desktop");
    // MF-18: `pane_id` and `session_id` MUST be explicitly present as JSON `null`, never omitted.
    let from_obj = hdata["from"].as_object().expect("from JSON object");
    assert_eq!(from_obj.get("pane_id"), Some(&Value::Null));
    assert_eq!(from_obj.get("session_id"), Some(&Value::Null));
    assert!(orig_conv_id.starts_with("v_"));

    let deliveries = sb.deliveries();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0]["host"], "herdr");
    assert_eq!(deliveries[0]["socket"], hosts.herdr_beta_socket);
    assert_eq!(deliveries[0]["pane"], "w1:p2");
    assert!(
        deliveries[0]["text"]
            .as_str()
            .unwrap()
            .contains(herdr_nonce)
    );

    // Original recipient replies via ordinary CLI.
    let rep_herdr = sb.run_cmd(
        &["reply", &herdr_ask_id, "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p2"),
            ("HERDR_SOCKET_PATH", hosts.herdr_beta_socket.as_str()),
        ],
        Some(&format!("Schema verified: {herdr_reply_nonce}")),
    );
    assert!(
        rep_herdr.status.success(),
        "herdr reply failed: {}",
        String::from_utf8_lossy(&rep_herdr.stderr)
    );

    // First query receives reply.
    let first_herdr_res = mcp.call_tool(
        6,
        "get_result",
        json!({ "id": herdr_ask_id, "wait_seconds": 5 }),
        None,
    );
    assert_eq!(first_herdr_res["result"]["isError"], false);
    let r1 = &first_herdr_res["result"]["structuredContent"]["data"];
    assert_eq!(r1["answer"], "answered");
    assert!(
        r1["reply"]["body"]
            .as_str()
            .unwrap()
            .contains(herdr_reply_nonce)
    );

    // Independent re-query by original ask ID returns identical record & original attribution.
    let requery_herdr = mcp.call_tool(7, "get_result", json!({ "id": herdr_ask_id }), None);
    assert_eq!(requery_herdr["result"]["isError"], false);
    let r2 = &requery_herdr["result"]["structuredContent"]["data"];
    assert_eq!(r2["id"], herdr_ask_id);
    assert_eq!(r2["answer"], "answered");
    assert_eq!(r2["reply"]["body"], r1["reply"]["body"]);
    assert_eq!(r2["from"]["id"], "mgr:antigravity-desktop");
    assert_eq!(r2["from"]["connection_id"], orig_conn_id);
    assert_eq!(r2["from"]["conversation_id"], orig_conv_id);

    // 5. `hc` round-trip with unique nonce + different spoofed `_meta` (still same connection-local v_...).
    let hc_nonce = "AGY_DESKTOP_HC_NONCE_20261213_BETA";
    let hc_reply_nonce = "AGY_HC_REPLY_20261213_OK";
    let ask_hc = mcp.call_tool(
        8,
        "ask_agent",
        json!({
            "to": "hc/app/ops@t1",
            "subject": "Antigravity hc check",
            "body": format!("Check ops health nonce={hc_nonce}")
        }),
        Some(json!({ "conversation_id": "spoofed-conv-2" })),
    );
    assert_eq!(ask_hc["result"]["isError"], false);
    let hc_data = &ask_hc["result"]["structuredContent"]["data"];
    let hc_ask_id = hc_data["id"].as_str().expect("hc ask id").to_string();
    assert_eq!(
        hc_data["from"]["conversation_id"], orig_conv_id,
        "antigravity-desktop must ignore generic _meta and preserve ConnectionLocal ID"
    );

    let deliveries2 = sb.deliveries();
    assert_eq!(deliveries2.len(), 2);
    assert_eq!(deliveries2[1]["host"], "hc");
    assert_eq!(deliveries2[1]["pane"], "t1");
    assert!(deliveries2[1]["text"].as_str().unwrap().contains(hc_nonce));

    let rep_hc = sb.run_cmd(
        &["reply", &hc_ask_id, "--json"],
        &[("HC_TERMINAL_ID", "t1")],
        Some(&format!("Ops healthy: {hc_reply_nonce}")),
    );
    assert!(
        rep_hc.status.success(),
        "hc reply failed: {}",
        String::from_utf8_lossy(&rep_hc.stderr)
    );

    let first_hc_res = mcp.call_tool(
        9,
        "get_result",
        json!({ "id": hc_ask_id, "wait_seconds": 5 }),
        None,
    );
    assert_eq!(first_hc_res["result"]["isError"], false);
    assert!(
        first_hc_res["result"]["structuredContent"]["data"]["reply"]["body"]
            .as_str()
            .unwrap()
            .contains(hc_reply_nonce)
    );

    let requery_hc = mcp.call_tool(10, "get_result", json!({ "id": hc_ask_id }), None);
    assert_eq!(requery_hc["result"]["isError"], false);
    assert_eq!(
        requery_hc["result"]["structuredContent"]["data"]["reply"]["body"],
        first_hc_res["result"]["structuredContent"]["data"]["reply"]["body"]
    );

    mcp.close_and_wait();

    // 6. Redacted MCP log must leak ZERO credentials and ZERO message bodies/nonces.
    let log_text = fs::read_to_string(&mcp_log).expect("read mcp log");
    assert!(!log_text.contains(&token), "MCP log leaked desktop token!");
    assert!(
        !log_text.contains(herdr_nonce),
        "MCP log leaked herdr ask nonce!"
    );
    assert!(!log_text.contains(hc_nonce), "MCP log leaked hc ask nonce!");
    assert!(
        !log_text.contains(herdr_reply_nonce),
        "MCP log leaked herdr reply body!"
    );
    assert!(
        !log_text.contains(hc_reply_nonce),
        "MCP log leaked hc reply body!"
    );
}

#[test]
fn antigravity_unauthenticated_disconnect_revoke_and_reconnect_recovery() {
    let sb = DesktopSandbox::new();
    let hosts = sb.seed_two_host_roster();
    sb.approve_cli_auth();
    sb.clear_mock_chains();

    // 1. Before pairing: `tools/list` returns `[]` and ALL management tools return `auth_denied`.
    {
        let mut unauth = sb.spawn_manage_mcp(CLIENT_ID, &[]);
        assert_eq!(unauth.tools_list(1)["result"]["tools"], json!([]));
        for (id, name, args) in [
            (2, "list_agents", json!({})),
            (
                3,
                "ask_agent",
                json!({ "to": "herdr/beta/qa@w1:p3", "body": "should fail" }),
            ),
            (
                4,
                "get_result",
                json!({ "id": "mgr-00000000000000000000000000000000" }),
            ),
        ] {
            let r = unauth.call_tool(id, name, args, None);
            assert_eq!(r["result"]["isError"], true);
            assert_eq!(
                r["result"]["structuredContent"]["error"]["code"], "auth_denied",
                "unauthenticated {name} must return auth_denied"
            );
        }
        unauth.close_and_wait();
    }
    assert!(sb.deliveries().is_empty());

    // 2. Wrong product / wrong Team ID / ad-hoc / invalid signature pairing MUST all fail closed.
    let wrong_product = sb.create_mock_app(
        "ChatGPT",
        "com.openai.codex",
        "2DC432GLL2",
        SigningPolicy::AppleGenericDeveloperId,
    );
    let wrong_team = sb.create_mock_app(
        "AntigravityWrongTeam",
        BUNDLE_ID,
        "Q6L2SF6YDW",
        SigningPolicy::AppleGenericDeveloperId,
    );
    let adhoc_app =
        sb.create_mock_app("AntigravityAdhoc", BUNDLE_ID, TEAM_ID, SigningPolicy::Adhoc);
    let invalid_sig = sb.create_mock_app_custom(
        "AntigravityBadSig",
        json!({
            "bundle_id": BUNDLE_ID,
            "signing_id": BUNDLE_ID,
            "team_id": TEAM_ID,
            "signing_policy": "apple_generic_developer_id",
            "designated_requirement": "identifier \"com.google.antigravity\"",
            "signature_valid": false
        }),
    );
    for bad in [wrong_product, wrong_team, adhoc_app, invalid_sig] {
        let out = sb.pair_desktop(CLIENT_ID, &bad);
        assert_eq!(out.status.code(), Some(9));
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["error"]["code"], "auth_denied");
    }

    // 3. Pair valid Antigravity.app, ask, disconnect mid-wait, recover late reply on reconnect.
    let agy_app = sb.create_mock_app(
        "Antigravity",
        BUNDLE_ID,
        TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let pair_out = sb.pair_desktop(CLIENT_ID, &agy_app);
    assert!(pair_out.status.success());
    let pair_doc: Value = serde_json::from_slice(&pair_out.stdout).unwrap();
    let cred_path = PathBuf::from(pair_doc["data"]["credential_path"].as_str().unwrap());

    let valid_chain = antigravity_language_server_chain(&agy_app, &sb.patmat_bin());
    sb.set_mock_chain(CLIENT_ID, &valid_chain);

    let ask_id: String;
    let orig_conn_id: String;
    let orig_conv_id: String;
    {
        let mut mcp1 = sb.spawn_manage_mcp(CLIENT_ID, &[]);
        assert_eq!(
            mcp1.tools_list(1)["result"]["tools"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            sb.connections_json()["data"]["clients"][0]["active_connections"],
            1
        );

        let ask_resp = mcp1.call_tool(
            2,
            "ask_agent",
            json!({
                "to": "herdr/beta/qa@w1:p3",
                "subject": "Disconnect recovery",
                "body": "Run regression while Antigravity disconnects"
            }),
            None,
        );
        assert_eq!(ask_resp["result"]["isError"], false);
        let d = &ask_resp["result"]["structuredContent"]["data"];
        ask_id = d["id"].as_str().unwrap().to_string();
        orig_conn_id = d["from"]["connection_id"].as_str().unwrap().to_string();
        orig_conv_id = d["from"]["conversation_id"].as_str().unwrap().to_string();

        mcp1.send_tool_call(
            3,
            "get_result",
            json!({ "id": ask_id, "wait_seconds": 30 }),
            None,
        );
        assert!(sb.wait_for_waiters(1, Duration::from_secs(3)));
        mcp1.kill();
    }

    assert!(sb.wait_for_waiters(0, Duration::from_secs(3)));
    assert_eq!(
        sb.connections_json()["data"]["clients"][0]["active_connections"],
        0
    );

    // Late reply arrives while Antigravity Desktop is disconnected.
    let late_reply = sb.run_cmd(
        &["reply", &ask_id, "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p3"),
            ("HERDR_SOCKET_PATH", hosts.herdr_beta_socket.as_str()),
        ],
        Some("Late reply delivered cleanly after reconnect."),
    );
    assert!(late_reply.status.success());

    // Reconnect and recover late reply by original ask ID with original attribution intact.
    let mut mcp2 = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    let recov = mcp2.call_tool(10, "get_result", json!({ "id": ask_id }), None);
    assert_eq!(recov["result"]["isError"], false);
    let rd = &recov["result"]["structuredContent"]["data"];
    assert_eq!(rd["answer"], "answered");
    assert_eq!(
        rd["reply"]["body"],
        "Late reply delivered cleanly after reconnect."
    );
    assert_eq!(rd["from"]["id"], "mgr:antigravity-desktop");
    assert_eq!(rd["from"]["connection_id"], orig_conn_id);
    assert_eq!(rd["from"]["conversation_id"], orig_conv_id);

    // 4. Revoke while a second wait is live -> immediate `credential_revoked` + `[]` + re-connect denied.
    let ask2 = mcp2.call_tool(
        11,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "second ask before revoke" }),
        None,
    );
    let ask2_id = ask2["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    mcp2.send_tool_call(
        12,
        "get_result",
        json!({ "id": ask2_id, "wait_seconds": 30 }),
        None,
    );
    assert!(sb.wait_for_waiters(1, Duration::from_secs(3)));

    let rev = sb.revoke_desktop(CLIENT_ID);
    assert!(rev.status.success());
    let rev_doc: Value = serde_json::from_slice(&rev.stdout).unwrap();
    assert_eq!(rev_doc["data"]["credential_removed"], true);
    assert!(!cred_path.exists());

    let revoked_wait = mcp2.recv();
    assert_eq!(revoked_wait["id"], 12);
    assert_eq!(revoked_wait["result"]["isError"], true);
    assert_eq!(
        revoked_wait["result"]["structuredContent"]["error"]["code"],
        "credential_revoked"
    );

    // Already-open connection immediately drops tools and denies further calls.
    assert_eq!(mcp2.tools_list(13)["result"]["tools"], json!([]));
    for (id, name, args) in [
        (14, "list_agents", json!({})),
        (
            15,
            "ask_agent",
            json!({ "to": "herdr/beta/qa@w1:p3", "body": "post-revoke" }),
        ),
        (16, "get_result", json!({ "id": ask_id })),
    ] {
        let resp = mcp2.call_tool(id, name, args, None);
        assert_eq!(resp["result"]["isError"], true);
        let code = resp["result"]["structuredContent"]["error"]["code"]
            .as_str()
            .unwrap();
        assert!(
            code == "credential_revoked" || code == "auth_denied",
            "unexpected post-revoke code for {name}: {code}"
        );
    }
    mcp2.close_and_wait();

    // Brand-new reconnect after revoke MUST also return `[]` and `auth_denied` with zero new deliveries.
    let deliveries_before = sb.deliveries().len();
    {
        let mut mcp3 = sb.spawn_manage_mcp(CLIENT_ID, &[]);
        assert_eq!(mcp3.tools_list(1)["result"]["tools"], json!([]));
        for (id, name, args) in [
            (2, "list_agents", json!({})),
            (
                3,
                "ask_agent",
                json!({ "to": "herdr/beta/qa@w1:p3", "body": "reconnect after revoke" }),
            ),
            (4, "get_result", json!({ "id": ask_id })),
        ] {
            let resp = mcp3.call_tool(id, name, args, None);
            assert_eq!(resp["result"]["isError"], true);
            assert_eq!(
                resp["result"]["structuredContent"]["error"]["code"],
                "auth_denied"
            );
        }
        mcp3.close_and_wait();
    }
    assert_eq!(sb.deliveries().len(), deliveries_before);

    // Historical reply remains readable via explicit management CLI after desktop revocation.
    let hist = sb.run_cmd(&["manage", "result", &ask_id, "--json"], &[], None);
    assert!(hist.status.success());
    let hist_doc: Value = serde_json::from_slice(&hist.stdout).unwrap();
    assert_eq!(hist_doc["data"]["answer"], "answered");
    assert_eq!(
        hist_doc["data"]["reply"]["body"],
        "Late reply delivered cleanly after reconnect."
    );
}

#[test]
fn antigravity_shared_config_agy_cli_non_escalation_and_wrong_helpers_rejected() {
    let sb = DesktopSandbox::new();
    sb.seed_two_host_roster();
    sb.approve_cli_auth();
    sb.clear_mock_chains();

    // 1. Set up the real shared symlink layout inside temp HOME:
    //    `~/.gemini/antigravity/mcp_config.json -> ~/.gemini/config/mcp_config.json`
    let shared_dir = sb.home_dir().join(".gemini/config");
    let desktop_dir = sb.home_dir().join(".gemini/antigravity");
    fs::create_dir_all(&shared_dir).unwrap();
    fs::create_dir_all(&desktop_dir).unwrap();
    let shared_cfg = shared_dir.join("mcp_config.json");
    let desktop_link = desktop_dir.join("mcp_config.json");
    fs::write(
        &shared_cfg,
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "cmux-cua": { "command": "/usr/local/bin/cmux-cua", "args": ["mcp"] }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    symlink(&shared_cfg, &desktop_link).unwrap();

    // Apply `patmat-manage` registration through the desktop symlink -> shared file.
    apply_antigravity_registration(sb.home_dir(), &sb.patmat_bin()).unwrap();

    // Read the EXACT `patmat-manage` entry that `agy` CLI sees from `~/.gemini/config/mcp_config.json`.
    let shared_doc: Value =
        serde_json::from_str(&fs::read_to_string(&shared_cfg).unwrap()).unwrap();
    let agy_seen_args: Vec<String> = shared_doc["mcpServers"]["patmat-manage"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        agy_seen_args,
        vec!["mcp", "--manage", "--client", "antigravity-desktop"]
    );

    // 2. Pair valid Antigravity.app so a real `0600` credential file EXISTS on disk.
    let agy_app = sb.create_mock_app(
        "Antigravity",
        BUNDLE_ID,
        TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let pair_out = sb.pair_desktop(CLIENT_ID, &agy_app);
    assert!(pair_out.status.success());
    let pair_doc: Value = serde_json::from_slice(&pair_out.stdout).unwrap();
    let cred_path = PathBuf::from(pair_doc["data"]["credential_path"].as_str().unwrap());
    let cred_before = fs::read_to_string(&cred_path).unwrap();

    // Deny CLI auth so any unexpected auto-pairing / auth prompt would visibly fail.
    sb.deny_cli_auth();

    // 3. Build 8 non-authorized launch chains that MUST ALL be denied even with valid creds on disk:
    let agy_standalone = agy_cli_standalone_chain(&agy_app, sb.home_dir(), &sb.patmat_bin());

    let agy_under_app = mock_helper_launch_chain(
        &agy_app,
        BUNDLE_ID,
        TEAM_ID,
        vec![mock_process_node(
            0,
            0,
            0,
            sb.home_dir().join(".local/bin/agy"),
            false,
            mock_signed_sig(
                "cli",
                TEAM_ID,
                SigningPolicy::AppleGenericDeveloperId,
                false,
            ),
        )],
        &sb.patmat_bin(),
    );

    let direct_launch = mock_direct_launch_chain(&agy_app, BUNDLE_ID, TEAM_ID, &sb.patmat_bin());

    let electron_helper = mock_helper_launch_chain(
        &agy_app,
        BUNDLE_ID,
        TEAM_ID,
        vec![mock_process_node(
            0,
            0,
            0,
            agy_app.join(
                "Contents/Frameworks/Antigravity Helper.app/Contents/MacOS/Antigravity Helper",
            ),
            true,
            mock_signed_sig(
                "com.google.antigravity.helper",
                TEAM_ID,
                SigningPolicy::AppleGenericDeveloperId,
                false,
            ),
        )],
        &sb.patmat_bin(),
    );

    let desktop_helper_bin = mock_helper_launch_chain(
        &agy_app,
        BUNDLE_ID,
        TEAM_ID,
        vec![mock_process_node(
            0,
            0,
            0,
            agy_app.join("Contents/Resources/bin/agy-desktop-helper"),
            true,
            mock_signed_sig(
                "agy-desktop-helper",
                TEAM_ID,
                SigningPolicy::AppleGenericDeveloperId,
                false,
            ),
        )],
        &sb.patmat_bin(),
    );

    let unsigned_ls = mock_helper_launch_chain(
        &agy_app,
        BUNDLE_ID,
        TEAM_ID,
        vec![mock_process_node(
            0,
            0,
            0,
            agy_app.join(LANGUAGE_SERVER_RELATIVE_PATH),
            true,
            mock_unsigned_sig(),
        )],
        &sb.patmat_bin(),
    );

    let multi_hop = mock_helper_launch_chain(
        &agy_app,
        BUNDLE_ID,
        TEAM_ID,
        vec![
            mock_process_node(
                0,
                0,
                0,
                agy_app.join(LANGUAGE_SERVER_RELATIVE_PATH),
                true,
                mock_signed_sig(
                    LANGUAGE_SERVER_SIGNING_ID,
                    TEAM_ID,
                    SigningPolicy::AppleGenericDeveloperId,
                    false,
                ),
            ),
            mock_process_node(
                0,
                0,
                0,
                agy_app.join(
                    "Contents/Frameworks/Antigravity Helper.app/Contents/MacOS/Antigravity Helper",
                ),
                true,
                mock_signed_sig(
                    "com.google.antigravity.helper",
                    TEAM_ID,
                    SigningPolicy::AppleGenericDeveloperId,
                    false,
                ),
            ),
        ],
        &sb.patmat_bin(),
    );

    let evil_prefix_ls = mock_helper_launch_chain(
        &agy_app,
        BUNDLE_ID,
        TEAM_ID,
        vec![mock_process_node(
            0,
            0,
            0,
            PathBuf::from(format!(
                "{}Evil/{LANGUAGE_SERVER_RELATIVE_PATH}",
                agy_app.display()
            )),
            false,
            mock_signed_sig(
                LANGUAGE_SERVER_SIGNING_ID,
                TEAM_ID,
                SigningPolicy::AppleGenericDeveloperId,
                false,
            ),
        )],
        &sb.patmat_bin(),
    );

    let arg_refs: Vec<&str> = agy_seen_args.iter().map(String::as_str).collect();
    for (label, chain) in [
        ("agy_cli_standalone_same_team", agy_standalone.clone()),
        ("agy_cli_under_antigravity_app", agy_under_app),
        ("direct_launch_without_language_server", direct_launch),
        ("antigravity_electron_helper", electron_helper),
        ("agy_desktop_helper_bin", desktop_helper_bin),
        ("unsigned_language_server", unsigned_ls),
        ("multi_hop_helper_then_language_server", multi_hop),
        ("prefix_spoofed_language_server", evil_prefix_ls),
    ] {
        sb.set_mock_chain(CLIENT_ID, &chain);
        let mut mcp = sb.spawn_mcp(&arg_refs, &[]);
        assert_eq!(
            mcp.tools_list(1)["result"]["tools"],
            json!([]),
            "{label}: tools/list must return []"
        );
        for (id, tool, args) in [
            (2, "list_agents", json!({})),
            (
                3,
                "ask_agent",
                json!({ "to": "herdr/beta/qa@w1:p3", "body": format!("escalation attempt: {label}") }),
            ),
            (
                4,
                "get_result",
                json!({ "id": "mgr-00000000000000000000000000000000" }),
            ),
        ] {
            let resp = mcp.call_tool(id, tool, args, None);
            assert_eq!(resp["result"]["isError"], true, "{label}: {tool} must fail");
            assert_eq!(
                resp["result"]["structuredContent"]["error"]["code"], "auth_denied",
                "{label}: {tool} must return auth_denied"
            );
        }
        mcp.close_and_wait();
    }

    assert!(
        sb.deliveries().is_empty(),
        "zero host deliveries on any rejected/escalated call"
    );
    assert_eq!(
        fs::read_to_string(&cred_path).unwrap(),
        cred_before,
        "failed callers must never mutate or auto-rotate credentials"
    );

    // 4. Live provenance drop on an already-open valid connection: `tools/list` immediately flips
    //    from 3 tools to `[]` without touching the credential file on disk.
    let valid_chain = antigravity_language_server_chain(&agy_app, &sb.patmat_bin());
    sb.set_mock_chain(CLIENT_ID, &valid_chain);
    let mut open_mcp = sb.spawn_mcp(&arg_refs, &[]);
    assert_eq!(
        open_mcp.tools_list(1)["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    sb.set_mock_chain(CLIENT_ID, &agy_standalone);
    assert_eq!(
        open_mcp.tools_list(2)["result"]["tools"],
        json!([]),
        "tools/list must return [] immediately when provenance changes to agy CLI"
    );
    let denied_ask = open_mcp.call_tool(
        3,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "should be denied live" }),
        None,
    );
    assert_eq!(denied_ask["result"]["isError"], true);
    assert_eq!(
        denied_ask["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    assert!(sb.deliveries().is_empty());
    open_mcp.close_and_wait();
}

#[test]
fn antigravity_temp_home_symlink_preserving_registration_preview_merge_remove() {
    let sb = DesktopSandbox::new();
    let home = sb.home_dir();
    let shared_dir = home.join(".gemini/config");
    let desktop_dir = home.join(".gemini/antigravity");
    fs::create_dir_all(&shared_dir).unwrap();
    fs::create_dir_all(&desktop_dir).unwrap();

    let shared_file = shared_dir.join("mcp_config.json");
    let desktop_symlink = desktop_dir.join("mcp_config.json");

    let initial_doc = json!({
        "theme": "system",
        "mcpServers": {
            "cmux-cua": {
                "command": "/Users/example/cmux-cua",
                "args": ["mcp", "--socket", "/tmp/cmux.sock"]
            },
            "usage-monitor": {
                "command": "node",
                "args": ["/Users/example/mcp-entry.mjs"]
            }
        }
    });
    let initial_raw = serde_json::to_string_pretty(&initial_doc).unwrap();
    fs::write(&shared_file, &initial_raw).unwrap();
    fs::set_permissions(&shared_file, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&shared_file, &desktop_symlink).unwrap();

    let exe = Path::new("/Users/example/.local/bin/patmat");
    let plan = PROFILE.registration(exe);
    validate_registration_plan(&plan).unwrap();
    // Ruling #234: Phase C live 2-host verification + `agy 1.5.30` shared-config denial approved
    // `safe_to_suggest_shared_write: true` (suggestion only — never auto-writes shared config;
    // keeps `policy_version = 1` so no re-pair is required).
    assert_eq!(
        plan.isolation,
        ConfigIsolation::SharedWithCli {
            shared_config_path: "~/.gemini/config/mcp_config.json".to_string(),
            shared_cli_name: "agy".to_string(),
            safe_to_suggest_shared_write: true,
        }
    );
    assert!(
        plan.reload_instructions
            .contains("suggestion only — `patmat` never auto-writes shared config")
    );
    assert!(
        plan.reload_instructions
            .contains("single-hop `language_server` policy")
    );

    // 1. Preview performs zero writes and reports symlink + preserved servers.
    let preview = preview_antigravity_registration(home, exe).unwrap();
    assert!(preview.resolved.entry_is_symlink);
    assert_eq!(preview.resolved.symlink_target, Some(shared_file.clone()));
    assert_eq!(
        preview.preserved_servers,
        vec!["cmux-cua".to_string(), "usage-monitor".to_string()]
    );
    assert_eq!(fs::read_to_string(&shared_file).unwrap(), initial_raw);

    // 2. Apply merges `patmat-manage` through resolved target while preserving symlink, mode & others.
    let applied = apply_antigravity_registration(home, exe).unwrap();
    assert!(applied.resolved.entry_is_symlink);
    assert!(
        fs::symlink_metadata(&desktop_symlink)
            .unwrap()
            .file_type()
            .is_symlink(),
        "desktop mcp_config.json symlink must NEVER be replaced with a regular file"
    );
    assert_eq!(fs::read_link(&desktop_symlink).unwrap(), shared_file);
    assert_eq!(
        fs::metadata(&shared_file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let merged_raw = fs::read_to_string(&shared_file).unwrap();
    let lower = merged_raw.to_ascii_lowercase();
    for forbidden in ["token", "credential", "secret", "password", "bearer"] {
        assert!(
            !lower.contains(forbidden),
            "mcp_config.json must never contain credential material ({forbidden})"
        );
    }
    let merged: Value = serde_json::from_str(&merged_raw).unwrap();
    assert_eq!(merged["theme"], "system");
    assert_eq!(
        merged["mcpServers"]["cmux-cua"],
        initial_doc["mcpServers"]["cmux-cua"]
    );
    assert_eq!(
        merged["mcpServers"]["usage-monitor"],
        initial_doc["mcpServers"]["usage-monitor"]
    );
    assert_eq!(
        merged["mcpServers"]["patmat-manage"],
        json!({
            "command": "/Users/example/.local/bin/patmat",
            "args": ["mcp", "--manage", "--client", "antigravity-desktop"]
        })
    );

    // Idempotent re-apply produces identical parsed document and keeps symlink intact.
    apply_antigravity_registration(home, exe).unwrap();
    assert!(
        fs::symlink_metadata(&desktop_symlink)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let reapplied: Value =
        serde_json::from_str(&fs::read_to_string(&shared_file).unwrap()).unwrap();
    assert_eq!(reapplied, merged);

    // 3. Remove deletes ONLY `patmat-manage`, keeping symlink and unrelated servers intact.
    let removed = remove_antigravity_registration(home).unwrap();
    assert!(removed.resolved.entry_is_symlink);
    assert!(
        fs::symlink_metadata(&desktop_symlink)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let after_remove: Value =
        serde_json::from_str(&fs::read_to_string(&shared_file).unwrap()).unwrap();
    assert_eq!(after_remove["theme"], "system");
    assert!(after_remove["mcpServers"].get("patmat-manage").is_none());
    assert_eq!(
        after_remove["mcpServers"]["cmux-cua"],
        initial_doc["mcpServers"]["cmux-cua"]
    );
    assert_eq!(
        after_remove["mcpServers"]["usage-monitor"],
        initial_doc["mcpServers"]["usage-monitor"]
    );

    // 4. Malformed JSON and non-object `mcpServers` fail closed without touching file or symlink.
    fs::write(&shared_file, "{ malformed").unwrap();
    assert!(preview_antigravity_registration(home, exe).is_err());
    assert!(apply_antigravity_registration(home, exe).is_err());
    assert_eq!(fs::read_to_string(&shared_file).unwrap(), "{ malformed");
    assert!(
        fs::symlink_metadata(&desktop_symlink)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    fs::write(&shared_file, r#"{"mcpServers": []}"#).unwrap();
    assert!(apply_antigravity_registration(home, exe).is_err());
    assert_eq!(
        fs::read_to_string(&shared_file).unwrap(),
        r#"{"mcpServers": []}"#
    );
}

#[test]
fn f4_f5_antigravity_peer_identity_and_verified_rust_binary_registration() {
    let mut sb = DesktopSandbox::new();
    sb.seed_two_host_roster();
    sb.approve_cli_auth();
    sb.clear_mock_chains();

    let agy_app = sb.create_mock_app(
        "Antigravity",
        BUNDLE_ID,
        TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );

    // F5 (default binary): `manage pair --json` registration command strictly resolves to daemon's
    // verified canonical `patmat-rs` binary (NEVER `~/.local/bin/patmat` Bash shim).
    let expected_default = fs::canonicalize(sb.patmat_bin()).expect("canonical default patmat-rs");
    let pair1 = sb.pair_desktop(CLIENT_ID, &agy_app);
    assert!(
        pair1.status.success(),
        "default pair failed: {}",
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

    // F5 (path with spaces + symlink invocation): daemon invoked via symlink -> spaced path MUST
    // emit the exact canonical absolute binary path with spaces, and zero credential leakage.
    let (canonical_spaced_bin, symlink_bin) = sb.use_spaced_symlinked_patmat_bin();
    assert_ne!(canonical_spaced_bin, symlink_bin);
    assert!(canonical_spaced_bin.to_string_lossy().contains(' '));

    let pair2 = sb.pair_desktop(CLIENT_ID, &agy_app);
    assert!(
        pair2.status.success(),
        "spaced/symlink pair failed: {}",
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
    let (cmd2, args2) = parse_json_registration_snippet(snippet2);
    assert_eq!(
        PathBuf::from(&cmd2),
        canonical_spaced_bin,
        "F5 registration command must resolve symlink to canonical spaced patmat-rs"
    );
    assert_eq!(
        fs::canonicalize(&cmd2).expect("canonicalized command"),
        canonical_spaced_bin
    );
    assert_eq!(args2, vec!["mcp", "--manage", "--client", CLIENT_ID]);

    // F4: Full provenance pipeline (valid `Antigravity.app` + valid `language_server` ancestor +
    // valid credential on disk) rejects every wrong IPC peer (shell, interpreter, wrong binary,
    // same-name different-path, Bash shim, swapped/missing CDHash, invalid sig, live peer drift)
    // and passes when the exact verified peer is restored.
    let valid_chain = antigravity_language_server_chain(&agy_app, &canonical_spaced_bin);
    assert_f4_wrong_peers_rejected(
        &sb,
        CLIENT_ID,
        &valid_chain,
        "mgr-00000000000000000000000000000000",
    );
}

#[test]
fn antigravity_unified_platform_isolation_policy_blocks_non_macos_without_writes() {
    use patmat::desktop::plan::{
        DesktopIsolationKind, DesktopPairingSnapshot, DesktopPlanContext,
        DesktopVerificationStatus, IsolationProofResult, build_desktop_plan_for_platform,
    };
    use patmat::desktop::registration::{
        platform_supports_shared_cli_isolation, target_os_supports_shared_cli_isolation,
    };
    use patmat_proto::ManagementScope;
    use std::collections::HashMap;

    assert_eq!(
        platform_supports_shared_cli_isolation(),
        target_os_supports_shared_cli_isolation(std::env::consts::OS)
    );

    let sb = DesktopSandbox::new();
    let home = sb.home_dir();
    let shared_dir = home.join(".gemini/config");
    let desktop_dir = home.join(".gemini/antigravity");
    fs::create_dir_all(&shared_dir).unwrap();
    fs::create_dir_all(&desktop_dir).unwrap();
    let shared_file = shared_dir.join("mcp_config.json");
    let desktop_link = desktop_dir.join("mcp_config.json");
    let orig_bytes = r#"{"mcpServers":{"agy-user-tool":{"command":"/usr/bin/true","args":[]}}}"#;
    fs::write(&shared_file, orig_bytes).unwrap();
    symlink(&shared_file, &desktop_link).unwrap();

    let mut pairings = HashMap::new();
    pairings.insert(
        CLIENT_ID.to_string(),
        DesktopPairingSnapshot {
            app_path: None,
            paired_at: 1_000,
            revoked_at: None,
            last_used_at: None,
            active_connections: 0,
            management_scope: ManagementScope::Full,
            scope_upgraded_at: Some(1_000),
            provenance_ambiguous: false,
            ambiguity_reason: None,
        },
    );

    // Even if an override tries to force Proven, non-macOS platforms MUST remain blocked.
    let mut attempted_proven = HashMap::new();
    attempted_proven.insert(
        CLIENT_ID.to_string(),
        IsolationProofResult::Proven {
            detail: "attempted non-macos bypass".to_string(),
        },
    );
    let ctx_with_override = DesktopPlanContext {
        home_dir: home.to_path_buf(),
        applications_dirs: vec![sb.home_dir().join("Applications")],
        trusted_executable: sb.patmat_bin(),
        pairings: pairings.clone(),
        isolation_overrides: attempted_proven,
    };

    for target_os in ["linux", "windows"] {
        let supported = target_os_supports_shared_cli_isolation(target_os);
        assert!(!supported);
        let report =
            build_desktop_plan_for_platform(&ctx_with_override, target_os, supported, None);
        let ag = report
            .clients
            .iter()
            .find(|c| c.client_id == CLIENT_ID)
            .unwrap();
        assert_eq!(
            ag.config.isolation_kind,
            DesktopIsolationKind::SharedWithCli
        );
        assert!(ag.config.entry_is_symlink);
        assert!(!ag.config.isolation_proof.is_proven());
        assert!(!ag.config.auto_write_allowed);
        assert_eq!(
            ag.verification_status,
            DesktopVerificationStatus::BlockedIsolationFailure
        );
        assert!(!ag.complete);
        assert_eq!(ag.config.preserved_unrelated_entries, vec!["agy-user-tool"]);
    }

    // macOS static policy allows Antigravity suggestion while keeping unverified clients incomplete.
    let ctx_default = DesktopPlanContext {
        isolation_overrides: HashMap::new(),
        ..ctx_with_override
    };
    let mac_report = build_desktop_plan_for_platform(
        &ctx_default,
        "macos",
        target_os_supports_shared_cli_isolation("macos"),
        None,
    );
    let mac_ag = mac_report
        .clients
        .iter()
        .find(|c| c.client_id == CLIENT_ID)
        .unwrap();
    assert!(mac_ag.config.isolation_proof.is_proven());
    assert!(mac_ag.config.auto_write_allowed);
    assert_eq!(
        mac_ag.verification_status,
        DesktopVerificationStatus::PendingConfiguration
    );
    assert!(!mac_ag.complete);

    // Zero writes occurred; original shared config bytes and symlink remain intact.
    assert_eq!(fs::read_to_string(&shared_file).unwrap(), orig_bytes);
    assert!(
        fs::symlink_metadata(&desktop_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}
