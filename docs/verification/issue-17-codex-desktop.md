# Issue #17 验证报告 · Codex Desktop（`codex-desktop`）接入

- **Issue**：`#17 [14] Codex Desktop 接入`
- **客户端 ID**：`codex-desktop`（身份 `mgr:codex-desktop`，`pane_id=null`、`session_id=null`）
- **唯一有效验收对象**：`/Applications/ChatGPT.app`（`26.1209.41427` build `40556`，`com.openai.codex`，Team `2DC432GLL2`）内的 **Codex 视图**（**ChatGPT Work 与终端 `codex` CLI 均不可代验**）
- **开发与演进修订**：初版实现 `386d32e`（基于 `1e4ddef`）→ 有序双跳 provenance + `KERN_PROCARGS2` argv 校验 `918feee`（`2a8b52b`）→ Phase C 真实 GUI 验收 **`4395b4b7ff500b088b6d81e99ebe196c76e1690e`**（生产发布二进制 SHA-256 `f3c6c531cea688ee855fc476b898abab806e24346ba30923e8e4c49fa81596c4`，常驻 Daemon `d_e2adecf3299b74207a442d658c933e02` PID `75361`）→ 裁决 #234 文档同步 **`f10507fe87457ad9d491d49402c82da427a1ba44`**（`c977a1b`，明确保持 `safe_to_suggest_shared_write: false`）。
- **验证日期**：`2026-12-13`（UTC；本地 CST `2026-12-14 01:14–02:15`）
- **总体结论**：**PASS（Phase C 真实 Codex 视图双宿主并发 A/B 倒序问答、双跳有序 provenance `1 -> 3 -> 0`、真实 `codex 0.177.3` CLI `auth_denied` 与停用恢复全部通过）**；**`safe_to_suggest_shared_write: false` 严格保留**（因 `app-server` 随应用全局拉起且 ChatGPT Work 未探测）；注：离线迟到回复重连与在线 `patmat manage revoke` Touch ID 撤销已在隔离 Daemon 套件（`desktop_codex` `6/6`）中验证，Phase C 未单独实机执行。

---

## 1. 统一证据分级表（裁决 #83 / #234）

| 证据层 | `herdr 0.9.5` | `Herdr.app 0.1.21` / `hc 0.1.23` |
|---|---|---|
| Code implementation | **PASS**（`crates/patmat/src/desktop/codex.rs` + `2a8b52b` 有序双跳 `[CodexCLI.app app-server -> Codex (Aperitif).app NodeService] -> ChatGPT.app` 与 `KERN_PROCARGS2` argv 校验；`safe_to_suggest_shared_write: false` 保留） | **PASS**（同左） |
| Offline contract tests | **PASS**（`desktop::codex` 单元测试 + `provenance` 双跳与 argv 校验单测） | **PASS**（同左） |
| Isolated daemon + MCP | **ISOLATED MCP PASS**（`desktop_codex` `6/6`，含并发 A/B 倒序、断开/重连/撤销与无签名 `codex` 拒绝） | **ISOLATED MCP PASS**（同左） |
| Native application signature | **PASS**（主应用 `/Applications/ChatGPT.app` `26.1209.41427`、`Codex (Aperitif).app` 与 `CodexCLI.app/Contents/MacOS/codex` 验签通过）；未签名脚本 `codex-cli/bin/codex` 保持 fail-closed 拒绝 | **PASS**（同左） |
| Real launcher provenance | **PASS**（Phase C 实机双跳 `[CodexCLI.app/Contents/MacOS/codex app-server -> Codex (Aperitif).app NodeService] -> ChatGPT.app`，连接 **`1 -> 3 -> 0`**；真实独立 `codex 0.177.3` CLI 返回 `NONE_CODEX_CLI` + `daemon.log` `auth_denied`，直接 shell 返回 `[]`/`auth_denied`） | **PASS**（同左） |
| Real Desktop roundtrip & concurrent A/B | **PASS**（Codex 视图 Thread B 向 `herdr/patmat-desk-verify/desk-herdr@w1:p1` 并发提问并在 Thread A 保持未答时率先回复，`delivery_unknown` 经 `get_result` 精确取回 `CDX-DESK-B-HERDR-20261214-0131B`） | **PASS**（Codex 视图 Thread A 向 `hc/app/desk-hc@t23` 提问并保持静默直至 B 落盘，随后释放并经 `get_result` 精确取回 `CDX-DESK-A-HC-20261214-0131A`，零串线） |
| Real disable / reconnect / revoke | **LIVE DISABLE PASS**（恢复 `~/.codex/config.toml` 并重启 `ChatGPT.app` 后连接 `3 -> 0`）；离线迟到回复重连与 `manage revoke` 见隔离套件 `desktop_codex`（Phase C 未单独实机执行） | **LIVE DISABLE PASS**（同左） |
| Ticket acceptance | **PASS**（Codex 视图限定；`safe_to_suggest_shared_write` 维持 `false`） | **PASS**（同左） |

---

## 2. `/Applications/ChatGPT.app` 签名与双跳 Provenance 策略

- **主应用身份**：`/Applications/ChatGPT.app`，`CFBundleIdentifier = com.openai.codex`，`CFBundleShortVersionString = 26.1209.41427`（build `40556`），Team `2DC432GLL2`（`Developer ID Application: OpenAI OpCo, LLC`），`Notarization Ticket = stapled`，`codesign --verify --deep --strict` 返回 exit `0`。
- **有序双跳策略（`2a8b52b` / `918feee` 落地，取代初版阻塞记录）**：
  - 唯一允许链（leaf → root）：
    1. `Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex`（`com.openai.codex.cli` / `codex`，Team `2DC432GLL2`，经 `KERN_PROCARGS2` 校验 `app-server` 角色参数）
    2. `Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)`（`com.openai.codex.helper`，Team `2DC432GLL2`，`NodeService` 角色）
    3. `Contents/MacOS/ChatGPT`（`com.openai.codex`，Team `2DC432GLL2`）
  - 外部独立 `codex` CLI（`/opt/homebrew/.../codex`）、未签名脚本 `Contents/Resources/codex-cli/bin/codex` 及非授权 helper 继续**永久拒绝**。

---

## 3. Phase C 真实 GUI 端到端实测证据（`4395b4b`，Codex 视图限定）

### 3.1 独立 `codex 0.177.3` CLI 与直接 Shell 负测

- 临时向 `~/.codex/config.toml` 追加无凭据 `[mcp_servers.patmat-manage]`（保留既有 `[mcp_servers.patmat]` 及所有其他配置）。
- **直接 shell 负测**：`tools/list` → `[]`；`tools/call list_agents` → `auth_denied`（`desktop launch chain for codex-desktop was truncated or unreadable`）。
- **真实独立 `codex 0.177.3` CLI 负测**：`codex exec`（session `01a27072-26cc-7c22-badc-5bac9eafc4e3`）读取同一 `~/.codex/config.toml` → 返回 **`NONE_CODEX_CLI`（0 个工具）**，`daemon.log` 记录 `{"timestamp":1797182863698,"method":"manage_authorize","error_code":"auth_denied","duration_ms":887}`，`0 active connection(s)`。

### 3.2 实机双跳进程链与连接生命周期（`1 -> 3 -> 0`）

合作重启 `ChatGPT.app`（PID `16151`）并严格切换至 **Codex 视图**（`切换模式，当前模式：Codex`，未进入 ChatGPT Work），`patmat doctor --json --no-start` 报告 `management client codex-desktop (Codex Desktop) paired; 1 active connection(s)`，并发双线程期间增长至 **`3 active connection(s)`**。

实机 `ps` 进程链（leaf → root）：
```text
pid=17088 ppid=16253: <BIN> mcp --manage --client codex-desktop
pid=16253 ppid=16225: /Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex -c features.code_mode_host=true app-server --analytics-default-enabled ...
pid=16225 ppid=16151: /Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif) --type=utility --utility-sub-type=node.mojom.NodeService ...
pid=16151 ppid=1:     /Applications/ChatGPT.app/Contents/MacOS/ChatGPT
```

### 3.3 并发 Thread A / Thread B 严格倒序问答记录（零串线）

在 Codex 视图下确认严格仅暴露 3 个工具（`mcp__patmat_manage__{list_agents,ask_agent,get_result}`），两线程均发现 `herdr/patmat-desk-verify/desk-herdr@w1:p1` 与 `hc/app/desk-hc@t23`。

| 字段 | Thread A（`Herdr.app 0.1.21` / `hc 0.1.23`） | Thread B（`herdr 0.9.5`） |
|---|---|---|
| 对话标题 | `"Run CDX-THREAD-A agent workflow"` | `"Request desk-herdr token reply"` |
| `ask_id` | `mgr-08346183514d1cb67d0b2263670fa9a8` | `mgr-b27bf6b56ae38d893ded4d9c43faca7d` |
| 发送者身份（各自独立连接 & 独立派生对话 ID） | `mgr:codex-desktop` · `c_7c7312c834ac7068c71f6787204c7df9` · `v_b581595c7f9b54bceff03b95028dffc4` (`pane_id=null`, `session_id=null`) | `mgr:codex-desktop` · `c_925ce39d3df57a7cf60feac0fe6fbf68` · `v_f45331f7d293257b9e754f7cb93b749b` (`pane_id=null`, `session_id=null`) |
| 目标实例 | `hc/app/desk-hc@t23`（`execution="started"`） | `herdr/patmat-desk-verify/desk-herdr@w1:p1`（`herdr` 如实返回 `delivery_unknown`） |
| 唯一 marker / nonce | `CDX-DESK-A-HC-20261214-0131A` | `CDX-DESK-B-HERDR-20261214-0131B` |
| 时间戳（只读 SQLite） | `A.created_at = 1797183161028`<br>`A.reply.saved_at = 1797183289891` | `B.created_at = 1797183248878`<br>`B.reply.saved_at = 1797183255119` |
| 严格倒序与零串线验证 | 初始 90s 等待在释放前如实超时为 `pending`（零 Thread B 泄露）；B 落盘后释放 A，Thread A 独立 `get_result` 精确取回 `CDX-DESK-A-HC-20261214-0131A` | 在 A 保持未答期间完成回复（实测 `B_REPLIED=1, A_REPLIED=0`）；Thread B 仅展示 `CDX-DESK-B-HERDR-20261214-0131B`（`1797183161028 < 1797183248878 < 1797183255119 < 1797183289891`） |

### 3.4 停用恢复与 `safe_to_suggest_shared_write: false` 保留原因

- **停用恢复**：将 `~/.codex/config.toml` 恢复至原始 SHA-256（`6285b33ff296b3e090bd918f98abd9ebd5369b291b8bb525b12879c5da52c65a`）并合作重启 `ChatGPT.app`（PID `26148`），确认 `codex-desktop` 连接由 **`3 -> 0`** 并保持为 `0`。
- **`safe_to_suggest_shared_write: false` 保留（裁决 #234）**：观测到 `ChatGPT.app` 启动即全局拉起 `CodexCLI.app/.../codex app-server`；因本次严格限定仅测 Codex 视图而未探测 ChatGPT Work，尚无正向证据证明 ChatGPT Work 无法复用同一 `app-server` MCP broker。依据裁决 #234，`crates/patmat/src/desktop/codex.rs` 必须维持 `safe_to_suggest_shared_write: false`，后续获得授权后再补齐 Work/broker 隔离验证。

---

## 4. 自动化与隔离套件覆盖

- `crates/patmat/tests/desktop_codex.rs`（`6/6` `ISOLATED MCP PASS`）：覆盖双宿主往返与复查、并发 A/B 倒序与元数据隔离、共享 CLI / 未签名 `codex` / 仿冒产品拒绝、断开/迟到回复/重连与在线撤销（`credential_revoked`），以及临时 HOME 软链接 TOML 注册与清理。
- 全量离线验证见 [issue-20-phase1-acceptance.md](./issue-20-phase1-acceptance.md)。
