#![cfg(feature = "test-support")]

//! Isolated integration tests for Issue #18 (`deepseek-desktop` — DeepSeek Harness Desktop).
//!
//! Exercises the real compiled `patmat-rs mcp --manage --client deepseek-desktop` subprocess
//! against an isolated daemon (`DesktopSandbox`) and two mock hosts (`herdr` + `hc`), using real
//! `VerifiedChain` fixtures through the full `evaluate_origin_with_invariants` +
//! `DeepSeekDesktopProfile::evaluate_origin` production pipeline (`ISOLATED MCP PASS`).
//!
//! NEVER touches real `/Applications/DeepSeek Harness.app` runtime, real `~/.dsh`, real Touch ID,
//! or live GUI windows (ruling #83 Part 2).

#[path = "common/desktop.rs"]
mod desktop_common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use desktop_common::{
    DesktopSandbox, assert_f4_wrong_peers_rejected, mock_direct_launch_chain,
    mock_helper_launch_chain, mock_process_node, mock_signed_sig, mock_unsigned_sig,
    parse_settings_ui_registration_snippet,
};
use patmat::desktop::deepseek::{
    CLIENT_ID, ELECTRON_HELPER_REL_PATH, ELECTRON_HELPER_SIGNING_ID, EXPECTED_BUNDLE_ID,
    EXPECTED_TEAM_ID, LAUNCH_POLICY_VERSION, MAIN_EXECUTABLE_REL_PATH, PROFILE,
};
use patmat::desktop::{
    ConfigIsolation, DesktopProfile, RegistrationFormat, SigningPolicy, validate_registration_plan,
};
use serde_json::{Value, json};

fn create_deepseek_mock_app(sb: &DesktopSandbox) -> PathBuf {
    sb.create_mock_app(
        "DeepSeek Harness",
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    )
}

fn wait_for_active_connections(sb: &DesktopSandbox, expected: u64, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let doc = sb.connections_json();
        let active = doc["data"]["clients"]
            .as_array()
            .and_then(|arr| arr.iter().find(|c| c["client_id"] == CLIENT_ID))
            .and_then(|c| c["active_connections"].as_u64())
            .unwrap_or(0);
        if active == expected {
            return true;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let doc = sb.connections_json();
    let active = doc["data"]["clients"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["client_id"] == CLIENT_ID))
        .and_then(|c| c["active_connections"].as_u64())
        .unwrap_or(0);
    active == expected
}

fn extract_tool_names(list_resp: &Value) -> Vec<String> {
    list_resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name").to_string())
        .collect()
}

#[test]
fn deepseek_desktop_cross_session_roundtrip_both_hosts_and_electron_helper_chain() {
    // 0. Cross-check static read-only inspection fixture against compiled DeepSeekDesktopProfile.
    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/desktop/deepseek/bundle_inspection.json");
    let fixture: Value =
        serde_json::from_str(&fs::read_to_string(&fixture_path).expect("read deepseek fixture"))
            .expect("parse deepseek fixture");
    let ident = PROFILE.expected_identity();
    assert_eq!(fixture["cf_bundle_identifier"], ident.bundle_id);
    assert_eq!(fixture["signing_id"], ident.signing_id);
    assert_eq!(fixture["team_id"], ident.team_id);
    assert_eq!(
        fixture["main_executable_rel_path"],
        MAIN_EXECUTABLE_REL_PATH
    );
    assert_eq!(
        fixture["allowed_electron_helper"]["signing_id"],
        ELECTRON_HELPER_SIGNING_ID
    );
    assert_eq!(
        fixture["allowed_electron_helper"]["relative_executable_path"],
        ELECTRON_HELPER_REL_PATH
    );

    let sb = DesktopSandbox::new();
    let hosts = sb.seed_two_host_roster();
    sb.approve_cli_auth();
    sb.clear_mock_chains();

    // 1. Pair mock `DeepSeek Harness.app` (no `dsh` CLI or `~/.dsh` anywhere in temp HOME).
    let app = create_deepseek_mock_app(&sb);
    let pair_out = sb.pair_desktop(CLIENT_ID, &app);
    assert!(
        pair_out.status.success(),
        "deepseek-desktop pair failed: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );
    let pair_doc: Value = serde_json::from_slice(&pair_out.stdout).expect("parse pair json");
    let cred_path = PathBuf::from(
        pair_doc["data"]["credential_path"]
            .as_str()
            .expect("credential_path"),
    );
    let cred_mode = fs::metadata(&cred_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(cred_mode, 0o600, "desktop credential file must be 0600");
    let token_raw = fs::read_to_string(&cred_path).unwrap();
    let token = token_raw.trim();
    assert_eq!(token.len(), 64, "32-byte hex credential");

    let snippet = pair_doc["data"]["registration_snippet"]
        .as_str()
        .expect("registration_snippet");
    let restart = pair_doc["data"]["restart_instructions"]
        .as_str()
        .expect("restart_instructions");
    assert!(snippet.contains("Server name: patmat-manage"));
    assert!(snippet.contains("Args: mcp --manage --client deepseek-desktop"));
    assert!(
        !snippet.contains(token),
        "registration snippet must never embed credentials"
    );
    assert!(
        !restart.contains(token),
        "restart instructions must never embed credentials"
    );
    assert!(
        !sb.home_dir().join(".dsh").exists(),
        "pairing deepseek-desktop must never create ~/.dsh or cordis.patch.yml"
    );

    // Confirm persisted v2 product-bound origin record in SQLite.
    sb.stop_daemon();
    {
        let store = patmat_store::Store::open(sb.state_dir(), 1_797_118_200_000).unwrap();
        let rec = store
            .get_management_client(CLIENT_ID)
            .unwrap()
            .expect("deepseek-desktop record");
        let origin: Value = serde_json::from_str(&rec.origin_requirement).unwrap();
        assert_eq!(origin["version"], 2);
        assert_eq!(origin["client_id"], CLIENT_ID);
        assert_eq!(origin["bundle_id"], EXPECTED_BUNDLE_ID);
        assert_eq!(origin["signing_id"], EXPECTED_BUNDLE_ID);
        assert_eq!(origin["team_id"], EXPECTED_TEAM_ID);
        assert_eq!(origin["signing_policy"], "apple_generic_developer_id");
        assert_eq!(
            origin["allowed_launch_chain"]["policy_version"],
            LAUNCH_POLICY_VERSION
        );
        assert_eq!(origin["allowed_launch_chain"]["allow_direct_launch"], true);
    }

    // 2. Configure direct launch chain (`Contents/MacOS/DeepSeek Harness` -> `patmat-rs`),
    //    matching the observed Electron-owned `dsh-desktop-host` process tree.
    let direct_chain =
        mock_direct_launch_chain(&app, EXPECTED_BUNDLE_ID, EXPECTED_TEAM_ID, &sb.patmat_bin());
    sb.set_mock_chain(CLIENT_ID, &direct_chain);

    let mut mcp = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    let init = mcp.initialize();
    assert_eq!(init["result"]["serverInfo"]["name"], "patmat-manage");
    mcp.send_initialized();

    let tools = extract_tool_names(&mcp.tools_list(2));
    assert_eq!(tools, vec!["list_agents", "ask_agent", "get_result"]);

    // 3. Discover real non-`dsh` cross-session targets across both `herdr` and `hc`.
    let listed = mcp.call_tool(3, "list_agents", json!({}), None);
    assert_eq!(listed["result"]["isError"], false);
    let agents = listed["result"]["structuredContent"]["data"]["agents"]
        .as_array()
        .expect("agents array");
    assert_eq!(
        agents.len(),
        5,
        "expected 5 cross-session non-dsh agents (4 herdr + 1 hc)"
    );
    assert!(
        agents.iter().all(|a| a["kind"] != "dsh"),
        "Issue #18 verification must not require dsh as peer target"
    );
    let has_herdr_qa = agents
        .iter()
        .any(|a| a["host"] == "herdr" && a["session_name"] == "beta" && a["pane_id"] == "w1:p3");
    let has_hc_ops = agents
        .iter()
        .any(|a| a["host"] == "hc" && a["pane_id"] == "t1");
    assert!(has_herdr_qa, "missing herdr/beta/qa@w1:p3 in roster");
    assert!(has_hc_ops, "missing hc/app/ops@t1 in roster");

    // Ambiguous target `db` (present in both alpha and beta) -> rejected with zero deliveries.
    let ambig = mcp.call_tool(
        4,
        "ask_agent",
        json!({ "to": "db", "body": "ambiguous probe" }),
        None,
    );
    assert_eq!(ambig["result"]["isError"], true);
    assert_eq!(
        ambig["result"]["structuredContent"]["error"]["code"],
        "ambiguous_target"
    );
    assert_eq!(sb.deliveries().len(), 0);

    // 4. Roundtrip #1: `herdr/beta/qa@w1:p3` (claude) with unique nonce + spoofed generic `_meta`.
    let herdr_nonce = "NONCE-ISSUE18-HERDR-7F3A9C";
    let ask_herdr = mcp.call_tool(
        5,
        "ask_agent",
        json!({
            "to": "herdr/beta/qa@w1:p3",
            "subject": "issue-18 herdr check",
            "body": format!("Confirm receipt of {herdr_nonce}")
        }),
        Some(json!({
            "conversation_id": "spoof-generic-conv-1",
            "session_id": "spoof-generic-sess-1",
            "thread_id": "spoof-generic-thread-1"
        })),
    );
    assert_eq!(ask_herdr["result"]["isError"], false);
    let ask_herdr_data = &ask_herdr["result"]["structuredContent"]["data"];
    let herdr_ask_id = ask_herdr_data["id"]
        .as_str()
        .expect("herdr ask id")
        .to_string();
    assert_eq!(ask_herdr_data["from"]["type"], "management");
    assert_eq!(ask_herdr_data["from"]["id"], format!("mgr:{CLIENT_ID}"));
    assert!(ask_herdr_data["from"]["pane_id"].is_null());
    assert!(ask_herdr_data["from"]["session_id"].is_null());
    let conv_1 = ask_herdr_data["from"]["conversation_id"]
        .as_str()
        .expect("conversation_id")
        .to_string();
    assert!(conv_1.starts_with("v_"));
    assert!(!conv_1.contains("spoof-generic"));

    let deliveries = sb.deliveries();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0]["host"], "herdr");
    assert_eq!(deliveries[0]["socket"], hosts.herdr_beta_socket);
    assert_eq!(deliveries[0]["pane"], "w1:p3");
    assert!(
        deliveries[0]["text"]
            .as_str()
            .unwrap()
            .contains(herdr_nonce)
    );

    // Target replies via ordinary CLI.
    let herdr_reply_text = format!("ACK {herdr_nonce} from herdr/beta/qa");
    let reply_out = sb.run_cmd(
        &["reply", &herdr_ask_id, "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p3"),
            ("HERDR_SOCKET_PATH", hosts.herdr_beta_socket.as_str()),
        ],
        Some(&herdr_reply_text),
    );
    assert!(
        reply_out.status.success(),
        "herdr qa reply failed: {}",
        String::from_utf8_lossy(&reply_out.stderr)
    );

    // First query + independent re-query by original ask ID.
    let res_first = mcp.call_tool(6, "get_result", json!({ "id": herdr_ask_id }), None);
    assert_eq!(res_first["result"]["isError"], false);
    assert_eq!(
        res_first["result"]["structuredContent"]["data"]["answer"],
        "answered"
    );
    assert_eq!(
        res_first["result"]["structuredContent"]["data"]["acceptance"],
        "unverified"
    );
    assert_eq!(
        res_first["result"]["structuredContent"]["data"]["reply"]["body"],
        herdr_reply_text
    );

    let res_requery = mcp.call_tool(7, "get_result", json!({ "id": herdr_ask_id }), None);
    assert_eq!(res_requery["result"]["isError"], false);
    assert_eq!(
        res_requery["result"]["structuredContent"]["data"]["reply"]["body"],
        herdr_reply_text
    );
    assert_eq!(
        res_requery["result"]["structuredContent"]["data"]["from"]["id"],
        format!("mgr:{CLIENT_ID}")
    );
    assert_eq!(
        res_requery["result"]["structuredContent"]["data"]["from"]["conversation_id"],
        conv_1
    );

    // 5. Roundtrip #2: `hc/app/ops@t1` (claude) with unique nonce + codex `_meta` (must be ignored
    //    on deepseek-desktop -> same connection-local `conv_1`!).
    let hc_nonce = "NONCE-ISSUE18-HC-4B2E1D";
    let ask_hc = mcp.call_tool(
        8,
        "ask_agent",
        json!({
            "to": "hc/app/ops@t1",
            "subject": "issue-18 hc check",
            "body": format!("Confirm receipt of {hc_nonce}")
        }),
        Some(json!({ "x-codex-turn-metadata": { "thread_id": "codex-only-thread" } })),
    );
    assert_eq!(ask_hc["result"]["isError"], false);
    let ask_hc_data = &ask_hc["result"]["structuredContent"]["data"];
    let hc_ask_id = ask_hc_data["id"].as_str().expect("hc ask id").to_string();
    assert_eq!(
        ask_hc_data["from"]["conversation_id"].as_str().unwrap(),
        conv_1,
        "deepseek-desktop must use ConnectionLocal and ignore both generic and codex _meta"
    );

    let hc_reply_text = format!("ACK {hc_nonce} from hc/app/ops");
    let hc_reply_out = sb.run_cmd(
        &["reply", &hc_ask_id, "--json"],
        &[("HC_TERMINAL_ID", "t1")],
        Some(&hc_reply_text),
    );
    assert!(
        hc_reply_out.status.success(),
        "hc ops reply failed: {}",
        String::from_utf8_lossy(&hc_reply_out.stderr)
    );

    let hc_res1 = mcp.call_tool(9, "get_result", json!({ "id": hc_ask_id }), None);
    assert_eq!(hc_res1["result"]["isError"], false);
    assert_eq!(
        hc_res1["result"]["structuredContent"]["data"]["reply"]["body"],
        hc_reply_text
    );
    let hc_res2 = mcp.call_tool(10, "get_result", json!({ "id": hc_ask_id }), None);
    assert_eq!(
        hc_res2["result"]["structuredContent"]["data"]["reply"]["body"],
        hc_reply_text
    );
    mcp.close_and_wait();

    // 6. Verify signed Electron utility helper launch chain (`DeepSeek Harness Helper.app`) also
    //    authenticates end-to-end through the real daemon and can query earlier results.
    let helper_node = mock_process_node(
        0,
        0,
        0,
        app.join(ELECTRON_HELPER_REL_PATH),
        true,
        mock_signed_sig(
            ELECTRON_HELPER_SIGNING_ID,
            EXPECTED_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
    );
    let helper_chain = mock_helper_launch_chain(
        &app,
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        vec![helper_node],
        &sb.patmat_bin(),
    );
    sb.set_mock_chain(CLIENT_ID, &helper_chain);

    let mut helper_mcp = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    assert_eq!(
        extract_tool_names(&helper_mcp.tools_list(1)),
        vec!["list_agents", "ask_agent", "get_result"]
    );
    let helper_requery = helper_mcp.call_tool(2, "get_result", json!({ "id": herdr_ask_id }), None);
    assert_eq!(helper_requery["result"]["isError"], false);
    assert_eq!(
        helper_requery["result"]["structuredContent"]["data"]["reply"]["body"],
        herdr_reply_text
    );
    helper_mcp.close_and_wait();
}

#[test]
fn deepseek_desktop_standalone_settings_registration_and_cli_node_launcher_rejection() {
    let sb = DesktopSandbox::new();
    sb.seed_two_host_roster();
    sb.approve_cli_auth();
    sb.clear_mock_chains();

    // 1. Validate RegistrationPlan contract (SettingsUi, InAppSettingsOnly, English CLI/JSON output
    //    per F11, zero credentials).
    let plan = PROFILE.registration(&sb.patmat_bin());
    validate_registration_plan(&plan).expect("deepseek registration plan valid");
    assert_eq!(plan.format, RegistrationFormat::SettingsUi);
    assert!(matches!(
        plan.isolation,
        ConfigIsolation::InAppSettingsOnly { ref manager_hint }
        if manager_hint.contains("@deepseek-ai/dsh-client-ui-connectors")
            && manager_hint.contains("Plugins -> Experimental Plugins")
            && manager_hint.contains("Add MCP Server")
            && manager_hint.is_ascii()
    ));
    assert!(plan.reload_instructions.contains("cordis.patch.yml"));
    assert!(plan.reload_instructions.contains("do NOT manually edit"));
    assert!(plan.reload_instructions.contains("local command transport"));
    assert!(
        plan.reload_instructions
            .contains("docs/desktop/deepseek.md")
    );
    assert!(plan.reload_instructions.is_ascii());
    assert!(plan.disable_instructions.contains("Edit -> Delete"));
    assert!(
        plan.disable_instructions
            .contains("patmat manage revoke deepseek-desktop")
    );
    assert!(plan.disable_instructions.is_ascii());

    // 2. Seed fake `~/.dsh/profiles/desktop/cordis.patch.yml` and `~/.dsh/profiles/web/cordis.yml`
    //    in temp HOME and assert ZERO mutation across pair + MCP + revoke.
    let desktop_profile_dir = sb.home_dir().join(".dsh/profiles/desktop");
    let web_profile_dir = sb.home_dir().join(".dsh/profiles/web");
    fs::create_dir_all(&desktop_profile_dir).unwrap();
    fs::create_dir_all(&web_profile_dir).unwrap();
    let patch_path = desktop_profile_dir.join("cordis.patch.yml");
    let web_path = web_profile_dir.join("cordis.yml");
    let patch_sentinel = "# sentinel desktop cordis patch\nplugins: {}\n";
    let web_sentinel = "# sentinel web cordis\nplugins: {}\n";
    fs::write(&patch_path, patch_sentinel).unwrap();
    fs::write(&web_path, web_sentinel).unwrap();

    let app = create_deepseek_mock_app(&sb);
    assert!(sb.pair_desktop(CLIENT_ID, &app).status.success());

    // 3. Even with a VALID paired credential on disk, every disallowed CLI / node / non-utility
    //    helper launcher MUST be rejected (`tools/list -> []`, `ask_agent -> auth_denied`, 0 deliveries).
    let rejected_chains = vec![
        (
            "external_dsh_cli",
            mock_helper_launch_chain(
                &app,
                EXPECTED_BUNDLE_ID,
                EXPECTED_TEAM_ID,
                vec![mock_process_node(
                    0,
                    0,
                    0,
                    PathBuf::from("/opt/homebrew/bin/dsh"),
                    false,
                    mock_signed_sig(
                        "dsh",
                        EXPECTED_TEAM_ID,
                        SigningPolicy::AppleGenericDeveloperId,
                        false,
                    ),
                )],
                &sb.patmat_bin(),
            ),
        ),
        (
            "bundled_dsh_cli_script",
            mock_helper_launch_chain(
                &app,
                EXPECTED_BUNDLE_ID,
                EXPECTED_TEAM_ID,
                vec![mock_process_node(
                    0,
                    0,
                    0,
                    app.join("Contents/Resources/runtime/cli/bin/dsh"),
                    true,
                    mock_unsigned_sig(),
                )],
                &sb.patmat_bin(),
            ),
        ),
        (
            "external_raw_node_unsigned",
            mock_helper_launch_chain(
                &app,
                EXPECTED_BUNDLE_ID,
                EXPECTED_TEAM_ID,
                vec![mock_process_node(
                    0,
                    0,
                    0,
                    PathBuf::from("/opt/homebrew/bin/node"),
                    false,
                    mock_unsigned_sig(),
                )],
                &sb.patmat_bin(),
            ),
        ),
        (
            "external_raw_node_same_team_signed",
            mock_helper_launch_chain(
                &app,
                EXPECTED_BUNDLE_ID,
                EXPECTED_TEAM_ID,
                vec![mock_process_node(
                    0,
                    0,
                    0,
                    PathBuf::from("/opt/homebrew/bin/node"),
                    false,
                    mock_signed_sig(
                        "node",
                        EXPECTED_TEAM_ID,
                        SigningPolicy::AppleGenericDeveloperId,
                        false,
                    ),
                )],
                &sb.patmat_bin(),
            ),
        ),
        (
            "bundled_runtime_node_wrapper",
            mock_helper_launch_chain(
                &app,
                EXPECTED_BUNDLE_ID,
                EXPECTED_TEAM_ID,
                vec![mock_process_node(
                    0,
                    0,
                    0,
                    app.join("Contents/Resources/runtime/bin/node"),
                    true,
                    mock_unsigned_sig(),
                )],
                &sb.patmat_bin(),
            ),
        ),
        (
            "bundled_link_entry_same_team_signed",
            mock_helper_launch_chain(
                &app,
                EXPECTED_BUNDLE_ID,
                EXPECTED_TEAM_ID,
                vec![mock_process_node(
                    0,
                    0,
                    0,
                    app.join("Contents/Resources/runtime/cli/link-entry"),
                    true,
                    mock_signed_sig(
                        "link-entry",
                        EXPECTED_TEAM_ID,
                        SigningPolicy::AppleGenericDeveloperId,
                        false,
                    ),
                )],
                &sb.patmat_bin(),
            ),
        ),
        (
            "electron_renderer_helper",
            mock_helper_launch_chain(
                &app,
                EXPECTED_BUNDLE_ID,
                EXPECTED_TEAM_ID,
                vec![mock_process_node(
                    0,
                    0,
                    0,
                    app.join("Contents/Frameworks/DeepSeek Harness Helper (Renderer).app/Contents/MacOS/DeepSeek Harness Helper (Renderer)"),
                    true,
                    mock_signed_sig(
                        "com.deepseek.dsh.helper.Renderer",
                        EXPECTED_TEAM_ID,
                        SigningPolicy::AppleGenericDeveloperId,
                        false,
                    ),
                )],
                &sb.patmat_bin(),
            ),
        ),
        (
            "electron_gpu_helper",
            mock_helper_launch_chain(
                &app,
                EXPECTED_BUNDLE_ID,
                EXPECTED_TEAM_ID,
                vec![mock_process_node(
                    0,
                    0,
                    0,
                    app.join("Contents/Frameworks/DeepSeek Harness Helper (GPU).app/Contents/MacOS/DeepSeek Harness Helper (GPU)"),
                    true,
                    mock_signed_sig(
                        "com.deepseek.dsh.helper.GPU",
                        EXPECTED_TEAM_ID,
                        SigningPolicy::AppleGenericDeveloperId,
                        false,
                    ),
                )],
                &sb.patmat_bin(),
            ),
        ),
        (
            "electron_plugin_helper",
            mock_helper_launch_chain(
                &app,
                EXPECTED_BUNDLE_ID,
                EXPECTED_TEAM_ID,
                vec![mock_process_node(
                    0,
                    0,
                    0,
                    app.join("Contents/Frameworks/DeepSeek Harness Helper (Plugin).app/Contents/MacOS/DeepSeek Harness Helper (Plugin)"),
                    true,
                    mock_signed_sig(
                        "com.deepseek.dsh.helper.Plugin",
                        EXPECTED_TEAM_ID,
                        SigningPolicy::AppleGenericDeveloperId,
                        false,
                    ),
                )],
                &sb.patmat_bin(),
            ),
        ),
        (
            "unsigned_electron_helper",
            mock_helper_launch_chain(
                &app,
                EXPECTED_BUNDLE_ID,
                EXPECTED_TEAM_ID,
                vec![mock_process_node(
                    0,
                    0,
                    0,
                    app.join(ELECTRON_HELPER_REL_PATH),
                    true,
                    mock_unsigned_sig(),
                )],
                &sb.patmat_bin(),
            ),
        ),
        (
            "wrong_anchor_executable_link_entry",
            {
                let mut c = mock_direct_launch_chain(
                    &app,
                    EXPECTED_BUNDLE_ID,
                    EXPECTED_TEAM_ID,
                    &sb.patmat_bin(),
                );
                c.anchor.as_mut().unwrap().canonical_executable =
                    app.join("Contents/Resources/runtime/cli/link-entry");
                c
            },
        ),
    ];

    for (label, chain) in rejected_chains {
        sb.set_mock_chain(CLIENT_ID, &chain);
        let mut bad_mcp = sb.spawn_manage_mcp(CLIENT_ID, &[]);
        let list = bad_mcp.tools_list(1);
        assert_eq!(
            list["result"]["tools"],
            json!([]),
            "disallowed launcher `{label}` must expose empty tool list"
        );
        let ask = bad_mcp.call_tool(
            2,
            "ask_agent",
            json!({ "to": "herdr/beta/qa@w1:p3", "body": format!("unauthorized {label}") }),
            None,
        );
        assert_eq!(
            ask["result"]["isError"], true,
            "disallowed launcher `{label}` ask_agent must error"
        );
        assert_eq!(
            ask["result"]["structuredContent"]["error"]["code"], "auth_denied",
            "disallowed launcher `{label}` must return auth_denied"
        );
        bad_mcp.close_and_wait();
    }

    // 4. Ordinary `patmat mcp` outside herdr/hc must expose `[]` and never elevate.
    let mut ordinary = sb.spawn_ordinary_mcp(&[]);
    assert_eq!(ordinary.tools_list(1)["result"]["tools"], json!([]));
    ordinary.close_and_wait();

    // Zero deliveries across all rejected attempts, and `~/.dsh` untouched.
    assert_eq!(sb.deliveries().len(), 0);
    assert_eq!(fs::read_to_string(&patch_path).unwrap(), patch_sentinel);
    assert_eq!(fs::read_to_string(&web_path).unwrap(), web_sentinel);
    let desktop_entries: Vec<_> = fs::read_dir(&desktop_profile_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        desktop_entries,
        vec!["cordis.patch.yml"],
        "no invented files may be written under ~/.dsh/profiles/desktop"
    );
}

#[test]
fn deepseek_desktop_lifecycle_disconnect_reconnect_revocation_and_failure_scenarios() {
    let sb = DesktopSandbox::new();
    let hosts = sb.seed_two_host_roster();
    sb.approve_cli_auth();
    sb.clear_mock_chains();

    // 1. Pairing rejections (P0-A): wrong bundle ID `com.deepseek.desktop`, wrong Team ID, adhoc.
    let wrong_bundle = sb.create_mock_app(
        "DeepSeekWrongBundle",
        "com.deepseek.desktop",
        EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let wrong_team = sb.create_mock_app(
        "DeepSeekWrongTeam",
        EXPECTED_BUNDLE_ID,
        "2DC432GLL2",
        SigningPolicy::AppleGenericDeveloperId,
    );
    let adhoc_bundle = sb.create_mock_app(
        "DeepSeekAdhoc",
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        SigningPolicy::Adhoc,
    );
    for bad in [wrong_bundle, wrong_team, adhoc_bundle] {
        let out = sb.pair_desktop(CLIENT_ID, &bad);
        assert_eq!(out.status.code(), Some(9), "bad bundle should exit 9");
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["error"]["code"], "auth_denied");
    }

    // 2. Unpaired / unauthenticated desktop MCP -> `[]` + `auth_denied`.
    {
        let mut unauth = sb.spawn_manage_mcp(CLIENT_ID, &[]);
        assert_eq!(unauth.tools_list(1)["result"]["tools"], json!([]));
        let res = unauth.call_tool(2, "list_agents", json!({}), None);
        assert_eq!(res["result"]["isError"], true);
        assert_eq!(
            res["result"]["structuredContent"]["error"]["code"],
            "auth_denied"
        );
        unauth.close_and_wait();
    }

    // 3. Pair valid `DeepSeek Harness.app`, connect session #1, ask, disconnect, receive late
    //    reply while disconnected, reconnect session #2, and retrieve by original ask ID.
    let app = create_deepseek_mock_app(&sb);
    assert!(sb.pair_desktop(CLIENT_ID, &app).status.success());
    let direct_chain =
        mock_direct_launch_chain(&app, EXPECTED_BUNDLE_ID, EXPECTED_TEAM_ID, &sb.patmat_bin());
    sb.set_mock_chain(CLIENT_ID, &direct_chain);

    let mut mcp1 = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    assert_eq!(extract_tool_names(&mcp1.tools_list(1)).len(), 3);
    assert!(
        wait_for_active_connections(&sb, 1, Duration::from_secs(3)),
        "expected active_connections == 1 after start"
    );

    let reconnect_nonce = "NONCE-ISSUE18-RECONNECT-9E11C0";
    let ask_out = mcp1.call_tool(
        2,
        "ask_agent",
        json!({
            "to": "herdr/alpha/web@w1:p1",
            "subject": "disconnect reconnect test",
            "body": format!("Late reply nonce {reconnect_nonce}")
        }),
        None,
    );
    assert_eq!(ask_out["result"]["isError"], false);
    let ask_id = ask_out["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_conn_id = ask_out["result"]["structuredContent"]["data"]["from"]["connection_id"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_conv_id = ask_out["result"]["structuredContent"]["data"]["from"]["conversation_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Disconnect session #1 (simulates disabling or restarting DeepSeek Harness Desktop).
    mcp1.close_and_wait();
    assert!(
        wait_for_active_connections(&sb, 0, Duration::from_secs(5)),
        "expected active_connections == 0 after disconnect"
    );

    // Target submits late reply while DeepSeek Desktop is offline.
    let late_reply = format!("LATE ACK {reconnect_nonce}");
    let reply_out = sb.run_cmd(
        &["reply", &ask_id, "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("HERDR_SOCKET_PATH", hosts.herdr_alpha_socket.as_str()),
        ],
        Some(&late_reply),
    );
    assert!(reply_out.status.success());

    // Reconnect session #2 and query by original ask ID.
    let mut mcp2 = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    assert_eq!(extract_tool_names(&mcp2.tools_list(1)).len(), 3);
    assert!(
        wait_for_active_connections(&sb, 1, Duration::from_secs(3)),
        "expected active_connections == 1 after reconnect"
    );
    let recovered = mcp2.call_tool(2, "get_result", json!({ "id": ask_id }), None);
    assert_eq!(recovered["result"]["isError"], false);
    assert_eq!(
        recovered["result"]["structuredContent"]["data"]["reply"]["body"],
        late_reply
    );
    assert_eq!(
        recovered["result"]["structuredContent"]["data"]["from"]["connection_id"], orig_conn_id,
        "reconnected query must preserve original connection_id"
    );
    assert_eq!(
        recovered["result"]["structuredContent"]["data"]["from"]["conversation_id"], orig_conv_id,
        "reconnected query must preserve original conversation_id"
    );

    // 4. Target unavailable (`stale_instance` for missing qualified pane, `target_not_found` for
    //    unknown short name) and blocked target (`blocked` / non-delivered error).
    let missing_qualified = mcp2.call_tool(
        3,
        "ask_agent",
        json!({ "to": "herdr/beta/nonexistent@w9:p9", "body": "probe missing qualified" }),
        None,
    );
    assert_eq!(missing_qualified["result"]["isError"], true);
    assert_eq!(
        missing_qualified["result"]["structuredContent"]["error"]["code"],
        "stale_instance"
    );

    let missing_unqualified = mcp2.call_tool(
        30,
        "ask_agent",
        json!({ "to": "nonexistent_target", "body": "probe missing unqualified" }),
        None,
    );
    assert_eq!(missing_unqualified["result"]["isError"], true);
    assert_eq!(
        missing_unqualified["result"]["structuredContent"]["error"]["code"],
        "target_not_found"
    );

    let deliveries_before_block = sb.deliveries().len();
    fs::write(sb.mock_state().join("prompt_mode"), "blocked").unwrap();
    let blocked = mcp2.call_tool(
        4,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "probe blocked" }),
        None,
    );
    // Phase 3 #39 AC2: blocked targets defer durably (`queued`, `target_blocked`) with zero deliveries.
    assert_eq!(blocked["result"]["isError"], false, "blocked={blocked}");
    assert_eq!(
        blocked["result"]["structuredContent"]["data"]["delivery"],
        "queued"
    );
    assert_eq!(
        blocked["result"]["structuredContent"]["data"]["defer_reason"],
        "target_blocked"
    );
    assert_eq!(
        sb.deliveries().len(),
        deliveries_before_block,
        "blocked target must not record a delivery"
    );
    fs::remove_file(sb.mock_state().join("prompt_mode")).unwrap();

    // 5. Revoke while session #2 is STILL open -> immediate `[]` on `tools/list` and `auth_denied`
    //    on `ask_agent` & `get_result`, followed by denial on fresh session #3.
    let revoke_out = sb.revoke_desktop(CLIENT_ID);
    assert!(
        revoke_out.status.success(),
        "revoke failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );
    assert_eq!(
        mcp2.tools_list(5)["result"]["tools"],
        json!([]),
        "open session must immediately hide tools after revoke"
    );
    let ask_revoked = mcp2.call_tool(
        6,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "after revoke" }),
        None,
    );
    assert_eq!(ask_revoked["result"]["isError"], true);
    assert_eq!(
        ask_revoked["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    let get_revoked = mcp2.call_tool(7, "get_result", json!({ "id": ask_id }), None);
    assert_eq!(get_revoked["result"]["isError"], true);
    assert_eq!(
        get_revoked["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    mcp2.close_and_wait();

    let mut mcp3 = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    assert_eq!(mcp3.tools_list(1)["result"]["tools"], json!([]));
    let list_revoked = mcp3.call_tool(2, "list_agents", json!({}), None);
    assert_eq!(list_revoked["result"]["isError"], true);
    assert_eq!(
        list_revoked["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    mcp3.close_and_wait();

    // Re-pair after revocation -> history is preserved and queryable by original ask ID.
    assert!(sb.pair_desktop(CLIENT_ID, &app).status.success());
    let mut mcp4 = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    assert_eq!(extract_tool_names(&mcp4.tools_list(1)).len(), 3);
    let hist = mcp4.call_tool(2, "get_result", json!({ "id": ask_id }), None);
    assert_eq!(hist["result"]["isError"], false);
    assert_eq!(
        hist["result"]["structuredContent"]["data"]["reply"]["body"],
        late_reply
    );
    mcp4.close_and_wait();

    // 6. Unreachable daemon: stop daemon and point `PATMAT_SOCKET` at an impossible path under a
    //    regular file so daemon connect/start fails cleanly with zero fallback host writes.
    sb.stop_daemon();
    let blocker_file = sb.state_dir().join("not_a_dir");
    fs::write(&blocker_file, "blocker").unwrap();
    let impossible_sock = blocker_file.join("daemon.sock");
    let deliveries_before_down = sb.deliveries().len();
    let mut down_mcp = sb.spawn_manage_mcp(
        CLIENT_ID,
        &[("PATMAT_SOCKET", impossible_sock.to_str().unwrap())],
    );
    assert_eq!(
        down_mcp.tools_list(1)["result"]["tools"],
        json!([]),
        "unreachable daemon must fail closed on tools/list"
    );
    let ask_down = down_mcp.call_tool(
        2,
        "ask_agent",
        json!({ "to": "herdr/beta/qa@w1:p3", "body": "daemon down probe" }),
        None,
    );
    assert_eq!(ask_down["result"]["isError"], true);
    let err_code = ask_down["result"]["structuredContent"]["error"]["code"]
        .as_str()
        .unwrap_or("");
    assert!(
        matches!(err_code, "daemon_unavailable" | "auth_denied"),
        "expected daemon_unavailable or auth_denied when daemon unreachable, got {err_code}"
    );
    assert_eq!(
        sb.deliveries().len(),
        deliveries_before_down,
        "unreachable daemon must never fall back to direct host delivery"
    );
    down_mcp.close_and_wait();
}

#[test]
fn deepseek_desktop_credential_rotation_failed_repair_preservation_and_redaction() {
    let sb = DesktopSandbox::new();
    sb.seed_two_host_roster();
    sb.approve_cli_auth();
    sb.clear_mock_chains();

    let app = create_deepseek_mock_app(&sb);
    let pair1 = sb.pair_desktop(CLIENT_ID, &app);
    assert!(pair1.status.success());
    let pair1_doc: Value = serde_json::from_slice(&pair1.stdout).unwrap();
    let cred_path = PathBuf::from(pair1_doc["data"]["credential_path"].as_str().unwrap());
    let token1 = fs::read_to_string(&cred_path).unwrap();

    let direct_chain =
        mock_direct_launch_chain(&app, EXPECTED_BUNDLE_ID, EXPECTED_TEAM_ID, &sb.patmat_bin());
    sb.set_mock_chain(CLIENT_ID, &direct_chain);

    // 1. Failed re-pair with wrong bundle ID (`com.deepseek.desktop`) MUST preserve existing valid
    //    credential and leave active sessions unaffected.
    let wrong_app = sb.create_mock_app(
        "DeepSeekWrongRepair",
        "com.deepseek.desktop",
        EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let bad_repair = sb.pair_desktop(CLIENT_ID, &wrong_app);
    assert_eq!(bad_repair.status.code(), Some(9));
    assert_eq!(fs::read_to_string(&cred_path).unwrap(), token1);

    let mut old_mcp_call = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    assert_eq!(extract_tool_names(&old_mcp_call.tools_list(1)).len(), 3);
    let mut old_mcp_list = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    assert_eq!(extract_tool_names(&old_mcp_list.tools_list(1)).len(), 3);

    // Send a request containing a sentinel body + spoofed _meta, verify neither credential nor raw
    // body nor spoofed thread ID leaks into `manage connections` or `daemon status`.
    let body_sentinel = "SENSITIVE_BODY_SENTINEL_18_XYZ";
    let ask = old_mcp_call.call_tool(
        2,
        "ask_agent",
        json!({
            "to": "herdr/beta/qa@w1:p3",
            "subject": "redaction check",
            "body": body_sentinel
        }),
        Some(json!({ "conversation_id": "RAW_SPOOF_THREAD_18" })),
    );
    assert_eq!(ask["result"]["isError"], false);

    let conns_raw = serde_json::to_string(&sb.connections_json()).unwrap();
    let status_raw = serde_json::to_string(&sb.daemon_status()).unwrap();
    for leak in [token1.trim(), body_sentinel, "RAW_SPOOF_THREAD_18"] {
        assert!(
            !conns_raw.contains(leak),
            "manage connections leaked sensitive value `{leak}`"
        );
        assert!(
            !status_raw.contains(leak),
            "daemon status leaked sensitive value `{leak}`"
        );
    }

    // 2. Valid re-pair rotates the credential -> old gen-1 session fails `tools/call` with
    //    `auth_denied`, and an open gen-1 session fails `tools/list` closed with `[]`, while a
    //    fresh session connects with the rotated credential.
    let pair2 = sb.pair_desktop(CLIENT_ID, &app);
    assert!(pair2.status.success());
    let token2 = fs::read_to_string(&cred_path).unwrap();
    assert_ne!(token1, token2, "re-pair must rotate desktop credential");

    let old_call = old_mcp_call.call_tool(3, "list_agents", json!({}), None);
    assert_eq!(old_call["result"]["isError"], true);
    assert_eq!(
        old_call["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );
    old_mcp_call.close_and_wait();

    assert_eq!(
        old_mcp_list.tools_list(2)["result"]["tools"],
        json!([]),
        "old session must fail closed on tools/list after credential rotation"
    );
    old_mcp_list.close_and_wait();

    let mut fresh_mcp = sb.spawn_manage_mcp(CLIENT_ID, &[]);
    assert_eq!(extract_tool_names(&fresh_mcp.tools_list(1)).len(), 3);
    fresh_mcp.close_and_wait();
}

#[test]
fn f4_f5_deepseek_peer_identity_and_verified_rust_binary_registration() {
    let mut sb = DesktopSandbox::new();
    sb.seed_two_host_roster();
    sb.approve_cli_auth();
    sb.clear_mock_chains();

    let app = create_deepseek_mock_app(&sb);

    // F5 (default binary) + F11 (English-only CLI/JSON guidance): `manage pair deepseek-desktop
    // --json` emits the canonical verified `patmat-rs` path and English instructions (no CJK).
    let expected_default = fs::canonicalize(sb.patmat_bin()).expect("canonical default patmat-rs");
    let pair1 = sb.pair_desktop(CLIENT_ID, &app);
    assert!(
        pair1.status.success(),
        "deepseek default pair failed: {}",
        String::from_utf8_lossy(&pair1.stderr)
    );
    let pair1_doc: Value = serde_json::from_slice(&pair1.stdout).expect("parse pair1 json");
    let snippet1 = pair1_doc["data"]["registration_snippet"]
        .as_str()
        .expect("snippet1");
    let restart1 = pair1_doc["data"]["restart_instructions"]
        .as_str()
        .expect("restart1");
    assert!(
        snippet1.is_ascii(),
        "F11: registration_snippet must be English/ASCII, got: {snippet1}"
    );
    assert!(
        restart1.is_ascii(),
        "F11: restart_instructions must be English/ASCII, got: {restart1}"
    );
    let (cmd1, args1) = parse_settings_ui_registration_snippet(snippet1);
    assert_eq!(PathBuf::from(&cmd1), expected_default);
    assert_eq!(args1, vec!["mcp", "--manage", "--client", CLIENT_ID]);

    // F5 (spaces + symlink): daemon invoked via symlink -> spaced path emits exact canonical path
    // with spaces, English-only guidance, and zero credential leakage.
    let (canonical_spaced_bin, symlink_bin) = sb.use_spaced_symlinked_patmat_bin();
    assert_ne!(canonical_spaced_bin, symlink_bin);
    assert!(canonical_spaced_bin.to_string_lossy().contains(' '));

    let pair2 = sb.pair_desktop(CLIENT_ID, &app);
    assert!(
        pair2.status.success(),
        "deepseek spaced/symlink pair failed: {}",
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
    assert!(snippet2.is_ascii());
    assert!(restart2.is_ascii());
    assert!(!snippet2.contains(&token));
    assert!(!restart2.contains(&token));
    assert!(!String::from_utf8_lossy(&pair2.stdout).contains(&token));
    let (cmd2, args2) = parse_settings_ui_registration_snippet(snippet2);
    assert_eq!(PathBuf::from(&cmd2), canonical_spaced_bin);
    assert_eq!(
        fs::canonicalize(&cmd2).expect("canonicalized command"),
        canonical_spaced_bin
    );
    assert_eq!(args2, vec!["mcp", "--manage", "--client", CLIENT_ID]);

    // F4: Both authorized DeepSeek launch shapes (direct main app AND signed Electron utility
    // helper) enforce direct IPC peer executable & live CDHash checks through the full pipeline.
    let valid_direct = mock_direct_launch_chain(
        &app,
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        &canonical_spaced_bin,
    );
    assert_f4_wrong_peers_rejected(
        &sb,
        CLIENT_ID,
        &valid_direct,
        "mgr-00000000000000000000000000000000",
    );

    let helper_node = mock_process_node(
        0,
        0,
        0,
        app.join(ELECTRON_HELPER_REL_PATH),
        true,
        mock_signed_sig(
            ELECTRON_HELPER_SIGNING_ID,
            EXPECTED_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
    );
    let valid_helper = mock_helper_launch_chain(
        &app,
        EXPECTED_BUNDLE_ID,
        EXPECTED_TEAM_ID,
        vec![helper_node],
        &canonical_spaced_bin,
    );
    assert_f4_wrong_peers_rejected(
        &sb,
        CLIENT_ID,
        &valid_helper,
        "mgr-00000000000000000000000000000000",
    );
}
