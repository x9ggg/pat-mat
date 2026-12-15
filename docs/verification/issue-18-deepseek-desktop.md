# Issue #18 Verification Report — DeepSeek Harness Desktop (`deepseek-desktop`)

- **Issue**: `#18` (`[15] DeepSeek Desktop 接入`)
- **Client ID**: `deepseek-desktop` (`mgr:deepseek-desktop`, `pane_id=null`, `session_id=null`)
- **Target Application**: `/Applications/DeepSeek Harness.app` (`0.3.0-rc.1` in Phase C; **`0.3.0-rc.2`** in Batch 4 locked candidate `5ef039c`, `com.deepseek.dsh`, Team `NAN929V4UM`)
- **Revision History**: Initial implementation `ad782c3` → Historical Phase C live GUI `4395b4b` / Ruling `#234` `f10507f` → Pre-merge hardening `a936f1f` / `90cdbbc` (`F4` peer live identity, `F5` verified `patmat-rs` path, `F11` English CLI/JSON output) → **Latest Same-Version Locked Candidate Live Verification `5ef039c1b1155e601645dbb1c02caee23c07b4b7`** (locked release binary SHA-256 `317b9a1166b3b9903013276e434b873e4cdcd491e5d25c643ef5ee98d3ebb553`, resident daemon `d_50f0945c27c0b05eb76b04b8a430b01c` PID `42211`).
- **Independence**: Completely independent of Issue `#15` (`dsh` CLI `0.2.2-rc.5`); no `dsh` peer is required, and `dsh` CLI results **never** substitute for DeepSeek Desktop.
- **Configuration Safety Compliance**: Pure Connectors UI registration (`RegistrationFormat::SettingsUi` / `ConfigIsolation::InAppSettingsOnly`), **zero** manual file edits to `~/.dsh/profiles/desktop/cordis.patch.yml` (exact SHA-256 `0e56f8ac9f2543ffe7865607dbed258e3ac8f043c22eb2294ec694e997df05fb` restored byte-for-byte directly via UI delete) and `~/.dsh/.credentials.yaml` untouched (`7f3ce8837fe6a2053f15b64c33ac1de5ec82a59467e434b3e1b4208a3ba637f7`).
- **Overall Verdict**: **PASS (`5ef039c` authentic Connectors UI live 2-host non-`dsh` GUI Q&A + `F5`/`F11` English pairing + `F4` live `dsh-desktop-host` provenance + 2/2 shell negatives + live toggle OFF `1 -> 0` + byte-for-byte UI delete SHA-256 restoration all PASS)** — with transparent disclosure of a residual host-architecture risk (**`dsh-desktop-host` `bash -> execve` in-place replacement**) and the **Connectors UI 4-item `Args` splitting** requirement documented in Section 0 and [`docs/desktop/deepseek.md`](../desktop/deepseek.md).

---

## 0. Batch 4 Locked Candidate (`5ef039c`) Same-Version Live Refresh (`0.3.0-rc.2`)

- **Pairing (`F5` + `F11`) & Negatives (Zero File Edits)**:
  - `manage pair deepseek-desktop --app "/Applications/DeepSeek Harness.app" --json`: `op_33d53016b7e182d7b5be0c9e1e4d9c72`, `paired_at=1797270859610`, zero secrets in stdout/stderr; **F5 PASS** (`command == <locked patmat-rs>`, `args == ["mcp", "--manage", "--client", "deepseek-desktop"]`, zero `env`); **F11 PASS** (100% ASCII English JSON/instructions referencing `@deepseek-ai/dsh-client-ui-connectors` and forbidding manual `cordis.patch.yml` edits); `cordis.patch.yml` & `.credentials.yaml` untouched.
  - **2/2 Shell Negatives PASS**: direct shell (`deepseek-desktop`) and wrong-client shell (`antigravity-desktop`) both returned `tools: []` and `list_agents -> auth_denied`.
- **Authentic Connectors UI Live Provenance & Dual-Host Q&A**:
  - Configured via DeepSeek Harness Connectors UI with **4 separate `Args` array items** (`["mcp", "--manage", "--client", "deepseek-desktop"]`):
  - **Live Chain**: `pid=44197 (<locked patmat-rs> mcp --manage --client deepseek-desktop) <- pid=31560 (/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness --expose-internals .../dsh-desktop-host/lib/index.js) <- pid=31542 (/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness) <- launchd`.
  - **Persistent Active Connection**: `c_c77a7be506fb9b2f44aac5d05a4d541f` (`v_fde53268c2ec70d0f3d69273547ccf2a`, `connected_at=1797272118859`, `doctor`: `1 active connection(s)`).
  - **Dual-Host Non-`dsh` Q&A** (both `from_type="management"`, `from_id="mgr:deepseek-desktop"`, `from_connection_id="c_c77a7be506fb9b2f44aac5d05a4d541f"`, `from_pane_id=null`, `from_session_id=null`):
    1. `herdr` (`herdr/patmat-b4-desk/desk-herdr@w1:p1`): `mgr-29b659eca377084c5b3e8e6bbfbb9548`, `created_at=1797272166938`, `saved_at=1797272170825`, reply `DSH-REAL-CONN-HERDR-A` (SHA-256 `6bd9299b…ecbee4a1`).
    2. `hc` (`hc/app/desk-hc@t25`): `mgr-0c33ad28cb916cb588198a4ab3c94808`, `created_at=1797272177007`, `delivery_state="delivered"`, `saved_at=1797272180487`, reply `DSH-REAL-CONN-HC-B` (SHA-256 `5982ac13…76ccdd`).
- **Live Toggle OFF (`1 -> 0`) & Byte-for-Byte UI Delete Restore**:
  - Toggling `patmat-manage` OFF disconnected `c_c77a7be5…` live (`disconnected_at=1797272327968`, `0` remaining `patmat-rs` PIDs, `0 active connection(s)`).
  - Deleting `patmat-manage` in Connectors UI restored `~/.dsh/profiles/desktop/cordis.patch.yml` **byte-for-byte directly** to exact pre-test SHA-256 `0e56f8ac9f2543ffe7865607dbed258e3ac8f043c22eb2294ec694e997df05fb` (zero manual edits; `~/.dsh/.credentials.yaml` untouched `7f3ce883…`).
- **Transparent Forensic Disclosures (Captured Prior to Authentic Connectors UI Run)**:
  1. **Connectors UI 4-Item `Args` Requirement**: Entering `mcp --manage --client deepseek-desktop` as a single string saves a 1-element YAML array (`args: ["mcp --manage --client deepseek-desktop"]`), causing `StdioClientTransport` to pass one invalid `argv[1]` (`rc=2`) and stay `disconnected`. Entering **4 separate array items** immediately connects live. Documented prominently in [`docs/desktop/deepseek.md`](../desktop/deepseek.md).
  2. **Residual Host-Architecture Risk (`dsh-desktop-host` `bash -> execve` In-Place Replacement)**: In `DeepSeek Harness.app` (`0.3.0-rc.2`), `dsh-desktop-host` (`Contents/MacOS/DeepSeek Harness`) spawns both Connectors MCP stdio servers and the coding agent’s `bash` tool shells. While normal `bash -> patmat-rs` WAS **blocked** (`daemon.log` `1797271195984`: `auth_denied`, `tools: []`), POSIX `exec <patmat-rs> mcp --manage --client deepseek-desktop` inside `bash` replaces `bash` in-place via `execve(2)`, retaining `ppid = dsh-desktop-host` (`intermediates: []`) — kernel-ancestry-indistinguishable from a Connectors UI `main_app_direct` launch. Mitigations are documented in [`docs/desktop/deepseek.md`](../desktop/deepseek.md) and [issue-20-phase1-acceptance.md](./issue-20-phase1-acceptance.md).

---

## 1. Standardized Evidence Matrix (Rulings `#83` & `#234`)

| 证据层 | `herdr 0.9.5` | `Herdr.app 0.1.21` / `hc 0.1.23` |
|---|---|---|
| Code implementation | **PASS** (`crates/patmat/src/desktop/deepseek.rs`, `policy_version=1`; `f10507f` updated Connectors UI hints per Ruling `#234`) | **PASS** (same) |
| Offline contract tests | **PASS** (`desktop::deepseek` unit tests + temp-HOME zero-mutation tests) | **PASS** (same) |
| Isolated daemon + MCP | **ISOLATED MCP PASS** (`tests/desktop_deepseek.rs` `5/5`, incl. `F4` peer check, `F11` English output, disconnect/late-reply/reconnect, revocation, credential rotation) | **ISOLATED MCP PASS** (same) |
| Native application signature | **PASS** (user-session `codesign --verify --strict --verbose=2`: `valid on disk`, `satisfies its Designated Requirement`) | **PASS** (same `/Applications/DeepSeek Harness.app` `0.3.0-rc.1` / `0.3.0-rc.2` bundle) |
| Real launcher provenance | **PASS** (`5ef039c` live on `0.3.0-rc.2`: `pid=44197 patmat-rs <- pid=31560 Contents/MacOS/DeepSeek Harness (dsh-desktop-host) <- pid=31542 Contents/MacOS/DeepSeek Harness`, `1 active connection(s)`; 2/2 shell negatives & normal in-app `bash` denied `[]` / `auth_denied`; `bash -> execve` residual risk disclosed) | **PASS** (same verified `0.3.0-rc.2` `dsh-desktop-host` chain) |
| Real Desktop roundtrip & `get_result` | **PASS** (`5ef039c` authentic Connectors UI live: `herdr/patmat-b4-desk/desk-herdr@w1:p1`, non-`dsh` `codex 0.177.3`, `ask_id=mgr-29b659eca377084c5b3e8e6bbfbb9548`, reply `DSH-REAL-CONN-HERDR-A`, `c_c77a7be5…`) | **PASS** (`5ef039c` authentic Connectors UI live: `hc/app/desk-hc@t25`, non-`dsh` `codex 0.177.3`, `ask_id=mgr-0c33ad28cb916cb588198a4ab3c94808`, `delivered`, reply `DSH-REAL-CONN-HC-B`, `c_c77a7be5…`) |
| Real disable / reconnect / revoke | **LIVE DISABLE PASS** (`5ef039c`: Connectors UI toggle OFF dropped `1 -> 0` live at `1797272327968`; UI `编辑 patmat-manage → 删除` restored `~/.dsh/profiles/desktop/cordis.patch.yml` byte-for-byte to exact original SHA-256 `0e56f8ac…`); isolated disconnect/late-reply/reconnect & `revoke` PASS in `desktop_deepseek` `5/5`; **real Touch ID live `manage revoke`: `NOT EXECUTED`** (Claude Desktop live results never substitute) | **LIVE DISABLE PASS** (same) |
| Ticket acceptance | **PASS** (`5ef039c` authentic Connectors UI 2-host GUI + `F4`/`F5`/`F11` + toggle/delete byte-for-byte SHA-256 restore verified; `dsh-desktop-host` `bash -> execve` residual risk transparently disclosed) | **PASS** (same) |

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

## 3. Historical Phase C Live GUI Evidence Sheet (`4395b4b`, Superseded by `5ef039c` in Section 0)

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

- `crates/patmat/tests/desktop_deepseek.rs` (`5/5` `ISOLATED MCP PASS`): cross-session non-`dsh` roundtrip on both `herdr` and `hc`; `F4` peer identity & `F11` English output checks; pure Settings UI registration with zero `cordis.patch.yml` / `cordis.yml` mutations and disallowed CLI/node/Electron-helper chains rejected; full disconnect -> offline late reply -> reconnect -> `get_result` & live `manage revoke` (`credential_revoked`) lifecycle; credential rotation, failed re-pair preservation, and redaction.
- Full offline deterministic CI counts on `5ef039c` are recorded in [issue-20-phase1-acceptance.md](./issue-20-phase1-acceptance.md).
