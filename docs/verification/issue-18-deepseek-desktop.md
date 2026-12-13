# Issue #18 Verification Report — DeepSeek Harness Desktop (`deepseek-desktop`)

- **Issue**: `#18` (`[15] DeepSeek Desktop 接入`)
- **Client ID**: `deepseek-desktop` (`mgr:deepseek-desktop`, `pane_id=null`, `session_id=null`)
- **Target Application**: `/Applications/DeepSeek Harness.app` (`0.3.0-rc.1`, `com.deepseek.dsh`, Team `NAN929V4UM`)
- **Revision History**: Initial implementation `ad782c3` (based on `1e4ddef`) → Phase C live GUI verification **`4395b4b7ff500b088b6d81e99ebe196c76e1690e`** (release binary SHA-256 `f3c6c531cea688ee855fc476b898abab806e24346ba30923e8e4c49fa81596c4`, resident daemon `d_e2adecf3299b74207a442d658c933e02` PID `75361`, pre-paired via human Touch ID) → Ruling `#234` Connectors UI guidance update **`f10507fe87457ad9d491d49402c82da427a1ba44`** (`c977a1b`).
- **Independence**: Completely independent of Issue `#15` (`dsh` CLI `0.2.2-rc.5`); no `dsh` peer is required, and `dsh` CLI results **never** substitute for DeepSeek Desktop.
- **Configuration Safety Compliance**: Pure Connectors UI registration (`RegistrationFormat::SettingsUi` / `ConfigIsolation::InAppSettingsOnly`), **zero** manual file edits to `~/.dsh/profiles/desktop/cordis.patch.yml` (exact SHA-256 `0e56f8ac9f2543ffe7865607dbed258e3ac8f043c22eb2294ec694e997df05fb` restored via UI delete) and `~/.dsh/.credentials.yaml` untouched (`7f3ce8837fe6a2053f15b64c33ac1de5ec82a59467e434b3e1b4208a3ba637f7`).
- **Overall Verdict**: **PASS (Phase C live 2-host GUI non-`dsh` Q&A + independent `get_result`, real `dsh-desktop-host` provenance, direct shell denial, live toggle OFF `1 -> 0`, and UI delete SHA-256 restoration all PASS)**; note: full live disconnect/late-reply/reconnect and live `patmat manage revoke` Touch ID tap are covered via isolated daemon tests (`desktop_deepseek` `4/4`) rather than executed live in Phase C (not inferred from toggle OFF alone).

---

## 1. Standardized Evidence Matrix (Rulings `#83` & `#234`)

| 证据层 | `herdr 0.9.5` | `Herdr.app 0.1.21` / `hc 0.1.23` |
|---|---|---|
| Code implementation | **PASS** (`crates/patmat/src/desktop/deepseek.rs`, `policy_version=1`; `f10507f` updated Connectors UI hints per Ruling `#234`) | **PASS** (same) |
| Offline contract tests | **PASS** (`desktop::deepseek` unit tests + temp-HOME zero-mutation tests) | **PASS** (same) |
| Isolated daemon + MCP | **ISOLATED MCP PASS** (`tests/desktop_deepseek.rs` `4/4`, incl. disconnect/late-reply/reconnect, revocation, credential rotation) | **ISOLATED MCP PASS** (same) |
| Native application signature | **PASS** (user-session `codesign --verify --strict --verbose=2`: `valid on disk`, `satisfies its Designated Requirement`) | **PASS** (same `/Applications/DeepSeek Harness.app` `0.3.0-rc.1` bundle) |
| Real launcher provenance | **PASS** (Phase C live: `pid=42392 patmat-rs <- pid=92166 Contents/MacOS/DeepSeek Harness (dsh-desktop-host) <- pid=92096 Contents/MacOS/DeepSeek Harness`, `1 active connection(s)`; direct shell denied `[]` / `auth_denied`) | **PASS** (same verified `0.3.0-rc.1` `dsh-desktop-host` chain) |
| Real Desktop roundtrip & `get_result` | **PASS** (Phase C live: `herdr/patmat-desk-verify/desk-herdr@w1:p1`, non-`dsh` `codex 0.177.3`, `ask_id=mgr-94e3219bafdf0f3f41e4a32ace52b189`, `op_f502d07166502ec36ea1d4bec4451fe1`, nonce `DSH-DESK-HERDR-20261214-0142A`, `delivery_unknown` truthfully returned without resend, independent `get_result` recovered exact token) | **PASS** (Phase C live: `hc/app/desk-hc@t23`, non-`dsh` `codex 0.177.3`, `ask_id=mgr-fde52d747ec41e513b949f53e7a5cf26`, nonce `DSH-DESK-HC-20261214-0142B`, first reply + independent `get_result` exact match) |
| Real disable / reconnect / revoke | **LIVE DISABLE PASS** (Connectors UI toggle OFF dropped `1 -> 0` live without restart; UI `编辑 patmat-manage → 删除` restored `~/.dsh/profiles/desktop/cordis.patch.yml` to exact original SHA-256 `0e56f8ac...`); live disconnect/late-reply/reconnect & live `manage revoke` covered in isolated suite `desktop_deepseek` (not executed live in Phase C) | **LIVE DISABLE PASS** (same) |
| Ticket acceptance | **PASS** (Phase C live 2-host GUI + provenance + Connectors UI toggle/delete SHA-256 verified; isolated suite covers late-reply/reconnect & revoke) | **PASS** (same) |

---

## 2. Read-Only Bundle & Live Connectors UI Surface (`0.3.0-rc.1`)

| Observation | Exact Observed Value |
|---|---|
| `CFBundleShortVersionString` / `CFBundleVersion` | `0.3.0-rc.1` (distinct from `dsh` CLI `0.2.2-rc.5`) |
| `CFBundleIdentifier` / `kSecCodeInfoIdentifier` | `com.deepseek.dsh` |
| `CFBundleExecutable` | `DeepSeek Harness` (`Contents/MacOS/DeepSeek Harness`) |
| `TeamIdentifier` | `NAN929V4UM` (`Developer ID Application: Hangzhou DeepSeek Artificial Intelligence Co., Ltd`) |
| `codesign --verify --strict --verbose=2` | `/Applications/DeepSeek Harness.app: valid on disk`, `satisfies its Designated Requirement` |
| Verified live launch chain (`ps`, Phase C) | `pid=42392 (<BIN> mcp --manage --client deepseek-desktop) <- pid=92166 (Contents/MacOS/DeepSeek Harness --expose-internals .../dsh-desktop-host/lib/index.js) <- pid=92096 (Contents/MacOS/DeepSeek Harness)` |
| Allowed signed intermediate helper | `Contents/Frameworks/DeepSeek Harness Helper.app/Contents/MacOS/DeepSeek Harness Helper` (`com.deepseek.dsh.helper`, Team `NAN929V4UM`) |
| Rejected in-bundle binaries | `DeepSeek Harness Helper (Renderer/GPU/Plugin).app`, `Contents/Resources/runtime/cli/link-entry`, unsigned `runtime/bin/node`, unsigned `runtime/cli/bin/dsh` |
| Verified `0.3.0-rc.1` Connectors UI path (updated in `f10507f` per Ruling `#234`) | **`插件` → `实验性插件` → 启用 `连接器` (`@deepseek-ai/dsh-client-ui-connectors`) → `插件` → `连接器` → `添加 MCP 服务器`** (transport `本地命令`, name `patmat-manage`, command = verified `patmat-rs` abs path, args `["mcp","--manage","--client","deepseek-desktop"]`, zero env/credentials, confirmed via `「运行本地命令？」`). **Zero manual edits to `~/.dsh/profiles/desktop/cordis.patch.yml`.** |

---

## 3. Phase C Live GUI Evidence Sheet (`4395b4b`)

- **Negative proof (direct shell)**: `tools/list` → `[]`; `tools/call list_agents` → `auth_denied` (`desktop launch chain for deepseek-desktop was truncated or unreadable`).
- **Live GUI session**: New conversation `"Call patmat-manage tools to query agent tokens"` exposed strictly 3 tools (`mcp__patmat-manage__{list_agents,ask_agent,get_result}`), discovering both non-`dsh` targets (`desk-herdr@w1:p1` and `desk-hc@t23`, both `codex 0.177.3`).
- **Sender attribution (both hosts)**: `from_id="mgr:deepseek-desktop"`, `from_connection_id="c_c78064180ea51e20793312643acf9234"`, `from_conversation_id="v_0b6bb9ab19f012fb915380b095fa295b"`, `from_pane_id=null`, `from_session_id=null`.

| Field | `herdr 0.9.5` Live Run | `Herdr.app 0.1.21` / `hc 0.1.23` Live Run |
|---|---|---|
| `build_revision` | `4395b4b7ff500b088b6d81e99ebe196c76e1690e` (Connectors UI hints updated in `f10507f`) | Same |
| DeepSeek Desktop version | `0.3.0-rc.1` (`com.deepseek.dsh`, Team `NAN929V4UM`) | Same |
| `daemon_id` / PID | `d_e2adecf3299b74207a442d658c933e02` / PID `75361` | Same |
| Unique marker / nonce | `DSH-DESK-HERDR-20261214-0142A` | `DSH-DESK-HC-20261214-0142B` |
| `ask_id` | `mgr-94e3219bafdf0f3f41e4a32ace52b189` (`op_f502d07166502ec36ea1d4bec4451fe1`) | `mgr-fde52d747ec41e513b949f53e7a5cf26` |
| Target instance (non-`dsh`) | `herdr/patmat-desk-verify/desk-herdr@w1:p1` (`codex 0.177.3`) | `hc/app/desk-hc@t23` (`codex 0.177.3`) |
| Delivery & first reply | `herdr 0.9.5` truthfully returned `delivery_unknown` (`agent_prompt_stalled`) without resend; reply persisted `saved_at=1797185010331` (`+4.0s`) and retrieved in GUI | `delivery="delivered"`, `execution="started"`, `saved_at=1797185016094` (`+3.8s`), displayed directly in GUI |
| Independent `get_result` re-query | DeepSeek GUI (`wait_seconds=30`) → exact `DSH-DESK-HERDR-20261214-0142A` | DeepSeek GUI (`wait_seconds=30`) → exact `DSH-DESK-HC-20261214-0142B` |
| Disable & UI removal cleanup | Connectors UI toggle `启用 patmat-manage` OFF dropped **`1 -> 0 active connection(s)` live without app restart**; UI `编辑 patmat-manage → 删除` + experimental `连接器` OFF restored `~/.dsh/profiles/desktop/cordis.patch.yml` to exact pre-run SHA-256 `0e56f8ac9f2543ffe7865607dbed258e3ac8f043c22eb2294ec694e997df05fb` (`~/.dsh/.credentials.yaml` untouched `7f3ce883...`) | Same (`0 active connection(s)`, zero manual edits) |

---

## 4. Automated & Isolated Verification Coverage

- `crates/patmat/tests/desktop_deepseek.rs` (`4/4` `ISOLATED MCP PASS`): cross-session non-`dsh` roundtrip on both `herdr` and `hc`; pure Settings UI registration with zero `cordis.patch.yml` / `cordis.yml` mutations and 11 disallowed CLI/node/Electron-helper chains rejected; full disconnect -> offline late reply -> reconnect -> `get_result` & live `manage revoke` (`credential_revoked`) lifecycle; credential rotation, failed re-pair preservation, and redaction.
- Full offline deterministic CI counts on `f10507f` are recorded in [issue-20-phase1-acceptance.md](./issue-20-phase1-acceptance.md).
